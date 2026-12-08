"""Function Emu — function emulator for IDA and Flare-Emu.

Run with Alt+F7 inside a Windows x64 function, or use run_at() from IDAPython.
Outside IDA: python func_emulator.py --self-test
See README.md in the distribution for configuration and limits.
"""

import collections
import bisect
import copy
import dataclasses
import hashlib
import math
import re
import struct
import time

ENGINE_VERSION = "2.2.0"
U64_MASK = (1 << 64) - 1
ENGINE_ARG_REGS = ("rcx", "rdx", "r8", "r9")
ENGINE_GP_REGS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip")
ENGINE_NONVOLATILE = ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15")
ENGINE_ENV_OPS = frozenset((
    "syscall", "sysret", "sysenter", "sysexit", "int", "int1", "int3", "into",
    "iret", "iretd", "iretq", "hlt", "in", "out", "ins", "insb", "insw", "insd",
    "outs", "outsb", "outsw", "outsd", "cpuid", "rdtsc", "rdtscp", "rdpmc", "rdmsr",
    "wrmsr", "rdrand", "rdseed", "xgetbv", "xsetbv", "swapgs", "cli", "sti",
    "invlpg", "lgdt", "lidt", "ltr", "lldt", "retf", "retfq", "ud2"))
PURE_MODELS = ("memcpy", "memmove", "memset", "memcmp", "strlen", "wcslen")
HEAP_MODELS = ("malloc", "calloc", "realloc", "free", "_msize", "_errno",
               "operator_new", "operator_new_array", "operator_delete", "operator_delete_array")
WIDE_MODELS = ("wmemcpy", "wmemmove", "wmemset", "wmemcmp")
TERMINAL_MODELS = ("cpp_throw", "throw_length_error", "throw_bad_alloc", "throw_out_of_range",
                   "throw_invalid_argument", "abort", "invalid_parameter_noreturn")
DEFAULT_MODELS = PURE_MODELS + WIDE_MODELS + HEAP_MODELS + TERMINAL_MODELS

MODEL_ALIASES = {
    "??2@YAPEAX_K@Z": "operator_new", "??_U@YAPEAX_K@Z": "operator_new_array",
    "??3@YAXPEAX@Z": "operator_delete", "??_V@YAXPEAX@Z": "operator_delete_array",
    "??3@YAXPEAX_K@Z": "operator_delete", "??_V@YAXPEAX_K@Z": "operator_delete_array",
    "_CxxThrowException": "cpp_throw", "__CxxThrowException": "cpp_throw",
    "?_Xlength_error@std@@YAXPEBD@Z": "throw_length_error",
    "?_Xbad_alloc@std@@YAXXZ": "throw_bad_alloc",
    "?_Xout_of_range@std@@YAXPEBD@Z": "throw_out_of_range",
    "?_Xinvalid_argument@std@@YAXPEBD@Z": "throw_invalid_argument",
    "_Xlength_error": "throw_length_error", "_Xbad_alloc": "throw_bad_alloc",
    "_Xout_of_range": "throw_out_of_range", "_Xinvalid_argument": "throw_invalid_argument",
    "_invalid_parameter_noinfo_noreturn": "invalid_parameter_noreturn",
    "invalid_parameter_noinfo_noreturn": "invalid_parameter_noreturn",
}
SCALAR_FORMATS = {"u8": "B", "i8": "b", "u16": "H", "i16": "h", "u32": "I",
                  "i32": "i", "u64": "Q", "i64": "q", "f32": "f", "f64": "d"}

def as_int(value, label="value"):
    if isinstance(value, bool):
        raise ValueError(f"{label}: expected an integer, not a boolean")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            try:
                return int(value, 10)
            except ValueError:
                pass
    raise ValueError(f"{label}: expected an integer or quoted hexadecimal number")

def bounded_int(value, lo, hi, label):
    n = as_int(value, label)
    if not lo <= n <= hi:
        raise ValueError(f"{label}: expected {lo} through {hi}, got {n}")
    return n

def hex_addr(value):
    return f"0x{value:X}"

def strict_keys(obj, allowed, label):
    if not isinstance(obj, dict):
        raise ValueError(f"{label}: expected an object")
    extra = set(obj) - set(allowed)
    if extra:
        raise ValueError(f"{label}: unknown keys {', '.join(sorted(extra))}")

def scalar_bytes(kind, value):
    if kind not in SCALAR_FORMATS:
        raise ValueError(f"Unknown scalar type {kind!r}")
    if kind.startswith("f"):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{kind} requires a finite number")
        try:
            value = float(value)
            if not math.isfinite(value):
                raise ValueError(f"{kind} requires a finite number; use hex for NaN/Inf bit patterns")
        except OverflowError as exc:
            raise ValueError(f"{kind} is out of range") from exc
    else:
        value = as_int(value)
    try:
        return struct.pack("<" + SCALAR_FORMATS[kind], value)
    except (struct.error, OverflowError) as exc:
        raise ValueError(f"{kind} value is out of range") from exc

@dataclasses.dataclass(frozen=True)
class Limits:
    max_instructions: int = 100000
    timeout_ms: int = 1000
    trace_limit: int = 256
    local_calls: bool = True
    max_call_depth: int = 64
    max_memory: int = 16 * 1024 * 1024
    max_heap_allocations: int = 512
    allow_global_writes: bool = True
    models: tuple = DEFAULT_MODELS

    @classmethod
    def parse(cls, raw=None):
        if isinstance(raw, cls):
            raw = dataclasses.asdict(raw)
        raw = {} if raw is None else raw
        strict_keys(raw, {f.name for f in dataclasses.fields(cls)}, "limits")
        data = dataclasses.asdict(cls())
        data.update(raw)
        for key, lo, hi in (("max_instructions", 1, 2000000), ("timeout_ms", 1, 30000),
                            ("trace_limit", 0, 10000), ("max_call_depth", 1, 256),
                            ("max_memory", 4096, 64 * 1024 * 1024),
                            ("max_heap_allocations", 1, 4096)):
            data[key] = bounded_int(data[key], lo, hi, key)
        for key in ("local_calls", "allow_global_writes"):
            if not isinstance(data[key], bool):
                raise ValueError(f"{key} must be true or false")
        if not isinstance(data["models"], (list, tuple)) or any(x not in DEFAULT_MODELS for x in data["models"]):
            raise ValueError("models must be a list selected from " + ", ".join(DEFAULT_MODELS))
        data["models"] = tuple(dict.fromkeys(data["models"]))
        return cls(**data)

@dataclasses.dataclass
class MemoryBlock:
    name: str
    address: int
    before: bytes
    readonly: bool = False
    argument_indices: tuple = ()
    storage: str = "input"
    live: bool = True
    initialized: object = None
    allocator: str = "malloc"
    origin: str = "input plan"
    freed_at: object = None

    @property
    def size(self):
        return len(self.before)

    @property
    def end(self):
        return self.address + self.size

    def contains(self, address, size):
        return self.address <= address and address + size <= self.end

def normalize_plan(plan, limits=None):
    """Validate the entire graph before any emulator memory is modified."""
    limits = Limits.parse(limits)
    strict_keys(plan, {"blocks", "args", "registers", "initializers", "snapshot"}, "plan")
    if "snapshot" in plan:
        if any(plan.get(key) for key in ("blocks", "args", "registers", "initializers")):
            raise ValueError("snapshot cannot be combined with synthetic blocks, args, registers or initializers")
        return {"blocks": [], "args": [], "registers": {}, "initializers": [],
                "snapshot": normalize_snapshot_plan(plan["snapshot"], limits)}
    raw_blocks = plan.get("blocks", [])
    args = plan.get("args")
    if not isinstance(raw_blocks, list) or len(raw_blocks) > 64:
        raise ValueError("blocks must be an array with at most 64 blocks")
    if not isinstance(args, list) or len(args) > 32:
        raise ValueError("args must be an explicit array of at most 32 arguments")
    blocks, names, total = [], set(), 0
    for raw in raw_blocks:
        strict_keys(raw, {"name", "size", "hex", "text", "encoding", "readonly", "writes", "pointers", "storage", "allocator", "alignment", "image_address"}, "block")
        name = raw.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,63}", name) or name in names:
            raise ValueError("Each block needs a unique identifier-like name")
        names.add(name)
        size = bounded_int(raw.get("size"), 1, 1024 * 1024, f"{name}.size")
        total += size
        if total > limits.max_memory:
            raise ValueError("Total block memory exceeds max_memory")
        readonly = raw.get("readonly", False)
        if not isinstance(readonly, bool):
            raise ValueError(f"{name}.readonly must be true or false")
        storage = raw.get("storage", "input")
        allocator = raw.get("allocator", "malloc")
        if storage not in ("input", "heap"):
            raise ValueError(f"{name}.storage must be input or heap")
        if allocator not in ("malloc", "operator_new", "operator_new_array"):
            raise ValueError(f"{name}.allocator is unsupported")
        if storage != "heap" and "allocator" in raw:
            raise ValueError(f"{name}: allocator only applies to heap storage")
        if storage == "heap" and readonly:
            raise ValueError(f"{name}: an owned heap block cannot be read-only")
        alignment = bounded_int(raw.get("alignment", 16), 16, 4096, f"{name}.alignment")
        if alignment & (alignment - 1):
            raise ValueError(f"{name}.alignment must be a power of two")
        if sum(key in raw for key in ("hex", "text", "image_address")) > 1:
            raise ValueError(f"{name}: choose hex, text or image_address")
        image_address = (bounded_int(raw["image_address"], 0x1000, U64_MASK - size + 1,
                                    name + ".image_address") if "image_address" in raw else None)
        initial = b""
        if "hex" in raw:
            if not isinstance(raw["hex"], str) or len(raw["hex"]) > size * 4 + 128:
                raise ValueError(f"{name}.hex is invalid or too large")
            try:
                initial = bytes.fromhex(raw["hex"])
            except ValueError as exc:
                raise ValueError(f"{name}.hex is invalid") from exc
        if "text" in raw:
            encoding = raw.get("encoding", "utf-8")
            if encoding not in ("utf-8", "utf-16le", "ascii") or not isinstance(raw["text"], str):
                raise ValueError(f"{name}: text must use utf-8, utf-16le or ascii")
            initial = raw["text"].encode(encoding) + (b"\0\0" if encoding == "utf-16le" else b"\0")
        if len(initial) > size:
            raise ValueError(f"{name}: initializer exceeds block size")
        data = bytearray(initial.ljust(size, b"\0"))
        writes = raw.get("writes", [])
        pointers = raw.get("pointers", [])
        if not isinstance(writes, list) or not isinstance(pointers, list) or len(writes) + len(pointers) > 1024:
            raise ValueError(f"{name}: too many or invalid writes/pointers")
        claimed, normalized_writes = set(), []
        for write in writes:
            strict_keys(write, {"offset", "type", "value"}, f"{name} write")
            content = scalar_bytes(write.get("type"), write.get("value"))
            offset = bounded_int(write.get("offset"), 0, size - len(content), f"{name} write offset")
            occupied = set(range(offset, offset + len(content)))
            if claimed & occupied:
                raise ValueError(f"{name}: overlapping writes are ambiguous")
            claimed.update(occupied)
            data[offset:offset + len(content)] = content
            normalized_writes.append({"offset": offset, "data": content})
        normalized_pointers = []
        for pointer in pointers:
            strict_keys(pointer, {"offset", "target", "target_offset", "target_ea"}, f"{name} pointer")
            offset = bounded_int(pointer.get("offset"), 0, size - 8, f"{name} pointer offset")
            if "target_ea" in pointer:
                if "target" in pointer or "target_offset" in pointer:
                    raise ValueError(f"{name}: target_ea cannot be combined with a block target")
                target_ea = bounded_int(pointer["target_ea"], 0x1000, U64_MASK, f"{name}.target_ea")
            elif not isinstance(pointer.get("target"), str):
                raise ValueError(f"{name}: pointer must name a block or supply a local code target_ea")
            occupied = set(range(offset, offset + 8))
            if claimed & occupied:
                raise ValueError(f"{name}: overlapping pointer writes are ambiguous")
            claimed.update(occupied)
            if "target_ea" in pointer:
                normalized_pointers.append({"offset": offset, "target_ea": target_ea})
            else:
                normalized_pointers.append({"offset": offset, "target": pointer["target"],
                                            "target_offset": as_int(pointer.get("target_offset", 0))})
        blocks.append({"name": name, "size": size, "data": bytes(data), "readonly": readonly,
                       "storage": storage, "allocator": allocator, "alignment": alignment,
                       "pointers": normalized_pointers, "image_address": image_address,
                       "writes": normalized_writes})
    block_map = {b["name"]: b for b in blocks}
    if sum(b["storage"] == "heap" for b in blocks) > limits.max_heap_allocations:
        raise ValueError("Initial owned heap blocks exceed max_heap_allocations")
    for b in blocks:
        for pointer in b["pointers"]:
            if "target_ea" in pointer:
                continue
            target = block_map.get(pointer["target"])
            if target is None or not 0 <= pointer["target_offset"] <= target["size"]:
                raise ValueError(f"{b['name']}: unknown target or invalid target offset")
    normalized_args = []
    for i, arg in enumerate(args):
        label = f"arg{i + 1}"
        if not isinstance(arg, dict):
            value = bounded_int(arg, -(1 << 63), U64_MASK, label) & U64_MASK
            normalized_args.append({"kind": "int", "value": value})
        elif "ref" in arg:
            strict_keys(arg, {"ref", "offset"}, label)
            target = block_map.get(arg["ref"])
            if target is None:
                raise ValueError(f"{label}: unknown block reference")
            offset = bounded_int(arg.get("offset", 0), 0, target["size"], label + ".offset")
            normalized_args.append({"kind": "pointer", "ref": arg["ref"], "offset": offset})
        elif len(arg) == 1 and next(iter(arg)) in ("f32", "f64"):
            kind = next(iter(arg))
            normalized_args.append({"kind": kind, "value": int.from_bytes(scalar_bytes(kind, arg[kind]), "little")})
        else:
            raise ValueError(f"{label}: expected integer, {{ref: block}}, {{f32: number}} or {{f64: number}}")
    registers = plan.get("registers", {})
    strict_keys(registers, set(ENGINE_GP_REGS) - {"rsp", "rip", *ENGINE_ARG_REGS}, "registers")
    registers = {key: bounded_int(val, -(1 << 63), U64_MASK, key) & U64_MASK for key, val in registers.items()}
    initializers = plan.get("initializers", [])
    if not isinstance(initializers, list) or len(initializers) > 8:
        raise ValueError("initializers must be an array of at most 8 real function calls")
    normalized_initializers = []
    for i, item in enumerate(initializers):
        strict_keys(item, {"entry", "args", "label", "success"}, f"initializer {i + 1}")
        entry = bounded_int(item.get("entry"), 0x1000, U64_MASK, "initializer.entry")
        label = item.get("label", f"Initialize with {hex_addr(entry)}")
        if not isinstance(label, str) or len(label) > 512:
            raise ValueError("initializer label must be text of at most 512 characters")
        init_plan = {"blocks": raw_blocks, "args": item.get("args")}

        normalize_plan(init_plan, limits)
        success = item.get("success")
        if success is not None:
            strict_keys(success, {"mask", "value"}, "initializer.success")
            mask = bounded_int(success.get("mask"), 1, U64_MASK, "initializer.success.mask")
            value = bounded_int(success.get("value"), 0, U64_MASK, "initializer.success.value")
            if value & ~mask:
                raise ValueError("initializer.success.value contains bits outside its mask")
            success = {"mask": mask, "value": value}
        normalized_initializers.append({"entry": entry, "args": item["args"], "label": label, "success": success})
    return {"blocks": blocks, "args": normalized_args, "registers": registers,
            "initializers": normalized_initializers}

class EmulationStop(Exception):
    pass

class Engine:
    def __init__(self, uc, alloc, backend, analysis, plan, limits=None, cancel=None,
                 previous=None, snapshot_source=None):
        import unicorn
        from unicorn import x86_const
        self.uc, self.u, self.x86 = uc, unicorn, x86_const
        self.alloc, self.backend = alloc, backend
        self.analysis = analysis
        self.entry = as_int(analysis["entry"])
        self.limits, self.cancel = Limits.parse(limits), cancel
        self.plan = normalize_plan(plan, self.limits)
        self.previous = previous
        self.snapshot_source = snapshot_source
        self.captured = None
        self.allocation_ranges = []
        self.reg_ids = {name: getattr(x86_const, "UC_X86_REG_" + name.upper()) for name in ENGINE_GP_REGS}
        self.reg_ids.update({f"xmm{i}": getattr(x86_const, f"UC_X86_REG_XMM{i}") for i in range(16)})
        self.reg_ids.update(eflags=x86_const.UC_X86_REG_EFLAGS, mxcsr=x86_const.UC_X86_REG_MXCSR)
        self.blocks = []
        self.block_map = {}
        self.hooks = []
        self.frames = []
        self.attempted = self.completed = self.modeled = 0
        self.pending = None
        self.last_completed = None
        self.root_all = set(analysis.get("root_addresses", analysis.get("root_instructions", [])))
        self.root_attempted, self.root_completed, self.all_completed = set(), set(), set()
        self.edges, self.hits = set(), collections.Counter()
        self.trace_head, self.trace_tail = [], collections.deque(maxlen=64)
        self.events, self.read_history = [], collections.deque(maxlen=64)
        self.calls, self.warnings = [], []
        self.masked_padding_reads = []
        self.global_before = {}
        self.global_written_bytes = 0
        self.global_tracking_truncated = False
        self.stop_info = None
        self.resume_at = None
        self.arguments = []
        self.fault_context = None
        self.memory_event_count = 0
        self.started = None
        self.deadline = None
        self.memory_reserved = sum(b["size"] for b in self.plan["blocks"])
        self.heap_events = []
        self.heap_event_count = 0
        self.heap_sequence = 0
        self.heap_allocations = 0
        self.errno_value = 0
        self.errno_block = None
        self.active_model = None
        imports = getattr(backend, "imports", {})
        imports = imports() if callable(imports) else imports
        self.import_slots = sorted(k for k in imports if isinstance(k, int)) if isinstance(imports, dict) else []
        self.modified_import_slots = set()

    def read_reg(self, name):
        name = name.lower()
        aliases = {"eax": ("rax", 32), "ecx": ("rcx", 32), "edx": ("rdx", 32),
                   "ebx": ("rbx", 32), "esi": ("rsi", 32), "edi": ("rdi", 32),
                   "esp": ("rsp", 32), "ebp": ("rbp", 32), "eip": ("rip", 32)}
        if name in aliases:
            parent, width = aliases[name]
            return self.read_reg(parent) & ((1 << width) - 1)
        return self.uc.reg_read(self.reg_ids[name])

    def write_reg(self, name, value):
        self.uc.reg_write(self.reg_ids[name], value)

    def snapshot(self):
        return {name: hex_addr(self.read_reg(name)) for name in self.reg_ids}

    def region_label(self, address, size=1):
        for b in self.blocks:
            if b.contains(address, size):
                return {"region": b.name, "offset": address - b.address}
        if hasattr(self, "stack_base") and self.stack_base <= address and address + size <= self.stack_end:
            return {"region": "stack", "offset": address - self.initial_rsp}
        if self.captured is not None:
            return {"region": "snapshot", "address": hex_addr(address)}
        return {"region": "image", "address": hex_addr(address)}

    def allocate(self, size):
        address = self.captured.allocate(size) if self.captured is not None else self.alloc(size)
        if not isinstance(address, int) or address < 0x1000 or address + size > (1 << 47):
            raise ValueError("Allocator returned an invalid x64 user-mode address")
        if self.captured is not None and any(base < address + size and address < base + 4096
                                             for base in self.captured.pages):
            self.fail("snapshot_address_collision", address=hex_addr(address), size=size)
        self.allocation_ranges.append((address, address + size))
        return address

    def allocate_aligned(self, size, alignment=16):
        return (self.allocate(max(1, size) + alignment - 1) + alignment - 1) & ~(alignment - 1)

    def setup(self):
        if "snapshot" in self.plan:
            self.captured = SnapshotMemory(self, self.plan["snapshot"], self.snapshot_source)
            self.captured.setup()
            return
        for name in ENGINE_GP_REGS:
            self.write_reg(name, 0)
        for i in range(16):
            self.write_reg(f"xmm{i}", 0)
        self.write_reg("eflags", 0x202)
        self.write_reg("mxcsr", 0x1F80)
        if self.previous is not None:
            for name in ("blocks", "block_map", "stack_size", "stack_base", "stack_end", "sentinel",
                         "memory_reserved", "heap_events", "heap_event_count", "heap_sequence",
                         "heap_allocations", "errno_value", "errno_block", "modified_import_slots"):
                setattr(self, name, getattr(self.previous, name))
            self.allocation_ranges = self.previous.allocation_ranges
            for block in self.blocks:
                block.before = bytes(self.uc.mem_read(block.address, block.size))
                block.argument_indices = ()
        else:
            self.stack_size = 0x40000
            self.stack_base = self.allocate(self.stack_size)
            self.stack_end = self.stack_base + self.stack_size
            self.sentinel = self.allocate(0x1000)
            self.uc.mem_write(self.sentinel, b"\x90")
        self.stack_initialized = bytearray(self.stack_size)
        self.initial_rsp = ((self.stack_end - 0x2000) & ~15) - 8
        self.write_reg("rsp", self.initial_rsp)
        self.write_reg("rip", self.entry)
        self.uc.mem_write(self.initial_rsp, struct.pack("<Q", self.sentinel))
        self.mark_stack(self.initial_rsp, 8)
        self.frames = [{"owner": self.entry, "return": self.sentinel, "stack": self.initial_rsp}]
        for b in ([] if self.previous is not None else self.plan["blocks"]):
            content = b["data"]
            if b["image_address"] is not None:
                reader = getattr(self.backend, "bytes_at", None)
                content = reader(b["image_address"], b["size"]) if reader else None
                if not isinstance(content, (bytes, bytearray)) or len(content) != b["size"]:
                    raise ValueError(f"{b['name']}: image_address does not supply {b['size']} exact IDB bytes")
                content = bytearray(content)
                for patch in b["writes"]:
                    content[patch["offset"]:patch["offset"] + len(patch["data"])] = patch["data"]
                content = bytes(content)
            address = self.allocate_aligned(b["size"], b["alignment"])
            block = MemoryBlock(b["name"], address, content, b["readonly"],
                                storage=b["storage"], allocator=b["allocator"],
                                initialized=bytearray(b"\x01" * b["size"]))
            if b["image_address"] is not None:
                block.origin = "IDB bytes at " + hex_addr(b["image_address"])
            self.blocks.append(block)
            self.block_map[block.name] = block
            self.uc.mem_write(address, content)
            if block.storage == "heap":
                self.heap_allocations += 1
        for b in ([] if self.previous is not None else self.plan["blocks"]):
            block = self.block_map[b["name"]]
            for pointer in b["pointers"]:
                if "target_ea" in pointer:
                    value = pointer["target_ea"]
                    if not self.backend.local_function(value):
                        raise ValueError(f"{b['name']}: target_ea {hex_addr(value)} is not a local function entry")
                else:
                    target = self.block_map[pointer["target"]]
                    value = target.address + pointer["target_offset"]
                self.uc.mem_write(block.address + pointer["offset"], struct.pack("<Q", value))
            block.before = bytes(self.uc.mem_read(block.address, block.size))
        for i, arg in enumerate(self.plan["args"]):
            if arg["kind"] == "pointer":
                b = self.block_map[arg["ref"]]
                value = b.address + arg["offset"]
                b.argument_indices += (i + 1,)
            else:
                value = arg["value"]
            if i < 4:
                location = f"xmm{i}" if arg["kind"] in ("f32", "f64") else ENGINE_ARG_REGS[i]
                self.write_reg(location, value)
            else:
                address = self.initial_rsp + 0x28 + (i - 4) * 8
                self.uc.mem_write(address, struct.pack("<Q", value))
                self.mark_stack(address, 8)
                location = f"[entry_rsp+0x{address - self.initial_rsp:X}]"
            self.arguments.append({"index": i + 1, "kind": arg["kind"], "location": location,
                                   "value_bits": hex_addr(value)})
        for name, value in self.plan["registers"].items():
            self.write_reg(name, value)

    def mark_stack(self, address, size):
        if self.captured is not None:
            return
        start = address - self.stack_base
        self.stack_initialized[start:start + size] = b"\x01" * size

    def stop(self, kind, **details):
        if self.stop_info is None:
            pc = self.read_reg("rip")
            self.stop_info = {"kind": kind, "pc": hex_addr(pc), **details}
            self.fault_context = self.snapshot()
        self.uc.emu_stop()

    def fail(self, kind, **details):
        self.stop(kind, **details)
        raise EmulationStop(kind)

    def padding_is_discarded(self, size, initialized):
        """Prove a widened MOV's undefined bytes die in a nearby register AND.

        Optimized native code sometimes loads a qword to extract one initialized
        bit-field byte. We accept only a straight-line, at-most-four-instruction
        proof with register-only intervening instructions that do not use the
        loaded register. No branch, memory access, call, or unknown instruction
        can intervene. The actual instructions still execute without modification.
        """
        if size not in (4, 8) or len(initialized) != size:
            return False
        pc = self.read_reg("rip")
        first = self.backend.instruction(pc)
        if first is None:
            return False

        def decode(item):
            try:
                raw = item.get("bytes", b"")
                raw = bytes.fromhex(raw) if isinstance(raw, str) else bytes(raw)
            except (TypeError, ValueError):
                return None
            rex = raw[0] if raw and 0x40 <= raw[0] <= 0x4F else 0
            pos = int(bool(rex))
            if len(raw) < pos + 2:
                return None
            opcode, modrm = raw[pos], raw[pos + 1]
            return raw, rex, pos, opcode, modrm

        decoded = decode(first)
        if decoded is None:
            return False
        raw, rex, pos, opcode, modrm = decoded
        if opcode != 0x8B or modrm >> 6 == 3 or (8 if rex & 8 else 4) != size:
            return False
        tracked = (modrm >> 3 & 7) + (8 if rex & 4 else 0)
        if tracked == 4:  
            return False
        undefined = sum(0xFF << (8 * i) for i, value in enumerate(initialized) if not value)
        cursor = pc + first["size"]
        for _ in range(4):
            item = self.backend.instruction(cursor)
            decoded = decode(item) if item else None
            if decoded is None or item.get("owner") != first.get("owner"):
                return False
            raw, rex, pos, opcode, modrm = decoded
            if modrm >> 6 != 3:
                return False
            reg = (modrm >> 3 & 7) + (8 if rex & 4 else 0)
            rm = (modrm & 7) + (8 if rex & 1 else 0)
            width = 64 if rex & 8 else 32
            if opcode in (0x81, 0x83):
                immediate_size = 1 if opcode == 0x83 else 4
                if len(raw) != pos + 2 + immediate_size:
                    return False
                if rm == tracked:
                    if modrm >> 3 & 7 != 4:  
                        return False
                    value = int.from_bytes(raw[-immediate_size:], "little", signed=True) & ((1 << width) - 1)
                    if undefined & value:
                        return False
                    if len(self.masked_padding_reads) < 128:
                        self.masked_padding_reads.append({"load": hex_addr(pc), "mask_instruction": hex_addr(cursor),
                                                         "mask": hex_addr(value), "size": size,
                                                         "undefined_byte_offsets": [i for i, value in enumerate(initialized) if not value],
                                                         "proof": "all undefined loaded bits are cleared before any use"})
                    return True

            elif opcode in (0x89, 0x8B):
                if tracked in (reg, rm):
                    return False
            else:
                return False
            cursor += item["size"]
        return False

    def check_memory(self, address, size, write=False, require_initialized=True):
        operation = "write" if write else "read"
        if size < 0 or address < 0 or address + size > 1 << 64:
            self.fail("invalid_memory_range", operation=operation, address=hex_addr(address), size=size)
        if size == 0:
            return
        if self.captured is None and self.stack_base <= address and address + size <= self.stack_end:
            offset = address - self.stack_base
            initialized = self.stack_initialized[offset:offset + size]
            if (not write and require_initialized and not all(initialized) and
                    not self.padding_is_discarded(size, initialized)):
                self.fail("uninitialized_stack_read", address=hex_addr(address), size=size,
                          stack_offset=address - self.initial_rsp)
            return
        for b in self.blocks:
            if b.storage == "heap" and (b.contains(address, size) or
                    address < b.end and address + size > b.address or address == b.address):
                if not b.live:
                    self.fail("use_after_free", operation=operation, address=hex_addr(address),
                              size=size, block=b.name, freed_at=b.freed_at)
                if not b.contains(address, size):
                    self.fail("heap_access_violation", operation=operation, address=hex_addr(address),
                              size=size, block=b.name, reason="access exceeds the requested allocation size")
            if b.contains(address, size):
                if write and b.readonly:
                    self.fail("buffer_access_violation", operation=operation, address=hex_addr(address),
                              size=size, block=b.name, reason="read-only block")
                offset = address - b.address
                if (not write and require_initialized and b.initialized is not None and
                        not all(b.initialized[offset:offset + size]) and
                        not self.padding_is_discarded(size, b.initialized[offset:offset + size])):
                    self.fail("uninitialized_heap_read" if b.storage == "heap" else "uninitialized_memory_read",
                              operation=operation, address=hex_addr(address), size=size, block=b.name,
                              reason="these bytes have not been initialized in this concrete case")
                return
            if address < b.end and address + size > b.address:
                self.fail("buffer_access_violation", operation=operation, address=hex_addr(address),
                          size=size, block=b.name, reason="access crosses the declared block boundary")
        if self.captured is not None:
            self.captured.ensure(address, size, operation)
            return
        if write:
            allowed = self.limits.allow_global_writes and self.backend.writable(address, size)
            executable = getattr(self.backend, "executable", lambda ea: False)(address)
            if not allowed or executable:
                self.fail("write_outside_model", operation=operation, address=hex_addr(address), size=size,
                          reason="image code writes are unsupported" if executable else "no writable modeled region")
        elif not self.backend.readable(address, size):
            self.fail("missing_memory_state", operation=operation, address=hex_addr(address), size=size)

    def checked_read(self, address, size, record=True, require_initialized=True):
        self.check_memory(address, size, require_initialized=require_initialized)
        try:
            data = bytes(self.uc.mem_read(address, size))
        except self.u.UcError:
            self.fail("unmapped_or_protected_memory", operation="read", address=hex_addr(address), size=size)
        if record and size:
            self.record_read(address, size, data)
        return data

    def record_read(self, address, size, data):
        row = {"step": self.attempted, "pc": hex_addr(self.read_reg("rip")),
               "address": hex_addr(address), "size": size, **self.region_label(address, size)}
        if size <= 8:
            row["value"] = hex_addr(int.from_bytes(data, "little"))
            self.read_history.append(row)
        self.memory_event_count += 1
        if len(self.events) < 256 and row["region"] != "stack":
            self.events.append(dict(row, operation="read"))

    def before_write(self, address, size):
        self.check_memory(address, size, write=True)
        begin = bisect.bisect_left(self.import_slots, address - 7)
        for slot in self.import_slots[begin:]:
            if slot >= address + size:
                break
            self.modified_import_slots.add(slot)
        if self.captured is None and self.stack_base <= address and address + size <= self.stack_end:
            self.mark_stack(address, size)
            return
        for b in self.blocks:
            if b.contains(address, size) and b.initialized is not None:
                offset = address - b.address
                b.initialized[offset:offset + size] = b"\x01" * size
                break
        if not any(b.contains(address, size) for b in self.blocks):
            self.global_written_bytes += size
            if len(self.global_before) + size <= 65536:
                old = bytes(self.uc.mem_read(address, size))
                for i, byte in enumerate(old):
                    self.global_before.setdefault(address + i, byte)
            else:
                self.global_tracking_truncated = True
        self.memory_event_count += 1
        if len(self.events) < 256:
            self.events.append({"step": self.attempted, "operation": "write", "address": hex_addr(address),
                                "size": size, **self.region_label(address, size)})

    def checked_write(self, address, data):
        if data:
            self.before_write(address, len(data))
            self.uc.mem_write(address, data)

    def initialization_mask(self, address, size):
        """Definedness travels with byte copies; copying padding need not read its value."""
        if self.captured is None and self.stack_base <= address and address + size <= self.stack_end:
            offset = address - self.stack_base
            return bytes(self.stack_initialized[offset:offset + size])
        for block in self.blocks:
            if block.contains(address, size) and block.initialized is not None:
                offset = address - block.address
                return bytes(block.initialized[offset:offset + size])
        return b"\x01" * size

    def restore_initialization(self, address, mask):
        if self.captured is None and self.stack_base <= address and address + len(mask) <= self.stack_end:
            offset = address - self.stack_base
            self.stack_initialized[offset:offset + len(mask)] = mask
            return
        for block in self.blocks:
            if block.contains(address, len(mask)) and block.initialized is not None:
                offset = address - block.address
                block.initialized[offset:offset + len(mask)] = mask
                return

    def copy_bytes(self, dest, src, count):

        content = self.checked_read(src, count, require_initialized=False)
        mask = self.initialization_mask(src, count)
        if not all(mask) and not (self.captured is None and self.stack_base <= dest and dest + count <= self.stack_end or
                                 any(b.contains(dest, count) for b in self.blocks)):
            self.fail("uninitialized_global_copy", address=hex_addr(dest), size=count,
                      reason="copying undefined bytes into IDB globals needs additional shadow state")
        self.checked_write(dest, content)
        self.restore_initialization(dest, mask)

    def heap_event(self, operation, **details):
        self.heap_event_count += 1
        if len(self.heap_events) < 512:
            self.heap_events.append({"operation": operation, "pc": hex_addr(self.read_reg("rip")), **details})

    def set_errno(self, value):
        self.errno_value = value
        if self.errno_block is not None:
            self.checked_write(self.errno_block.address, struct.pack("<I", value))

    def errno_address(self):
        if self.errno_block is None:
            data = struct.pack("<I", self.errno_value)
            name = self.unique_block_name("runtime_errno")
            self.errno_block = MemoryBlock(name, self.allocate(4), data, storage="runtime",
                                          initialized=bytearray(b"\x01" * 4), origin="modeled CRT thread errno")
            self.blocks.append(self.errno_block)
            self.block_map[name] = self.errno_block
            self.uc.mem_write(self.errno_block.address, data)
        return self.errno_block.address

    def unique_block_name(self, prefix):
        name, suffix = prefix, 1
        while name in self.block_map:
            name = f"{prefix}_{suffix}"
            suffix += 1
        return name

    def heap_failure(self, model, size, reason):
        self.set_errno(12)  
        self.heap_event("allocation_failed", model=model, size=size, pointer="0x0", reason=reason)
        if model in ("operator_new", "operator_new_array"):
            self.fail("cpp_exception", model=model, exception="std::bad_alloc", unwind_supported=False,
                      reason=reason)
        return 0

    def heap_allocate(self, size, model="malloc", zero=False):
        if not 0 <= size <= U64_MASK:
            return self.heap_failure(model, size, "size_t multiplication overflow")
        charge = max(1, size)
        if charge > self.limits.max_memory or self.memory_reserved + charge > self.limits.max_memory:
            return self.heap_failure(model, size, "configured cumulative memory budget exhausted")
        if self.heap_allocations >= self.limits.max_heap_allocations:
            return self.heap_failure(model, size, "configured allocation count exhausted")
        try:

            address = self.allocate_aligned(charge)
            data = (b"\0" if zero else b"\xCC") * size
        except (MemoryError, self.u.UcError) as exc:
            return self.heap_failure(model, size, f"emulator allocation failed: {type(exc).__name__}")
        self.heap_sequence += 1
        name = self.unique_block_name(f"heap_{self.heap_sequence:04d}")
        family = model if model in ("operator_new", "operator_new_array") else "malloc"
        block = MemoryBlock(name, address, data, storage="heap", allocator=family,
                            initialized=bytearray((b"\x01" if zero else b"\0") * size), origin=model)
        self.blocks.append(block)
        self.block_map[name] = block
        if data:
            self.uc.mem_write(address, data)
        self.heap_allocations += 1
        self.memory_reserved += charge
        self.heap_event("allocate", model=model, pointer=hex_addr(address), size=size,
                        block=name, zero_initialized=zero)
        return address

    def owned_heap_block(self, address, model):
        block = next((b for b in self.blocks if b.address == address and b.storage == "heap"), None)
        if block is None:
            self.fail("invalid_free", model=model, address=hex_addr(address),
                      reason="pointer is not the base of an owned heap allocation")
        if not block.live:
            self.fail("double_free" if model in ("free", "operator_delete", "operator_delete_array") else "use_after_free",
                      model=model, address=hex_addr(address), block=block.name, freed_at=block.freed_at)
        expected = {"operator_delete": "operator_new", "operator_delete_array": "operator_new_array"}.get(model, "malloc")
        if block.allocator != expected:
            self.fail("allocation_family_mismatch", model=model, address=hex_addr(address),
                      allocator=block.allocator, expected_allocator=expected)
        return block

    def heap_free(self, address, model="free"):
        if not address:
            self.heap_event("free", model=model, pointer="0x0", size=0, null_noop=True)
            return
        block = self.owned_heap_block(address, model)
        block.live = False
        block.freed_at = hex_addr(self.read_reg("rip"))
        self.heap_event("free", model=model, pointer=hex_addr(address), size=block.size, block=block.name)

    def heap_reallocate(self, address, size):
        if not address:
            return self.heap_allocate(size, "realloc")
        old = self.owned_heap_block(address, "realloc")
        if size == 0:
            self.heap_free(address, "realloc")
            return 0
        new_address = self.heap_allocate(size, "realloc")
        if not new_address:
            return 0
        count = min(old.size, size)
        self.copy_bytes(new_address, address, count)
        self.heap_free(address, "realloc")
        self.heap_event("reallocate", model="realloc", old_pointer=hex_addr(address),
                        pointer=hex_addr(new_address), old_size=old.size, size=size)
        return new_address

    def memory_hook(self, uc, access, address, size, value, user_data):
        if self.stop_info is not None:
            uc.emu_stop()
            return
        try:
            if access == self.u.UC_MEM_WRITE:
                self.before_write(address, size)
            else:
                self.checked_read(address, size)
        except EmulationStop:
            pass
        except Exception as exc:
            self.stop("hook_error", error=f"memory hook: {type(exc).__name__}: {exc}")

    def invalid_memory_hook(self, uc, access, address, size, value, user_data):
        operation = ("write" if access in (self.u.UC_MEM_WRITE_UNMAPPED, self.u.UC_MEM_WRITE_PROT)
                     else "execute" if access in (self.u.UC_MEM_FETCH_UNMAPPED, self.u.UC_MEM_FETCH_PROT) else "read")
        if self.captured is not None and operation != "execute":
            try:
                self.check_memory(address, size, write=operation == "write")
                return True
            except EmulationStop:
                return False
            except Exception as exc:
                self.stop("snapshot_error", error=f"{type(exc).__name__}: {exc}")
                return False
        self.stop("unmapped_or_protected_memory", operation=operation, address=hex_addr(address), size=size)
        return False

    def interrupt_hook(self, uc, number, user_data):
        self.stop("cpu_interrupt", interrupt=number)

    def invalid_instruction_hook(self, uc, user_data):
        self.stop("unsupported_cpu_instruction")
        return False

    def commit_pending(self, next_pc=None):
        if self.pending is None:
            return
        insn = self.pending
        address = insn["address"]
        self.completed += 1
        self.hits[address] += 1
        self.all_completed.add(address)
        if address in self.root_all:
            self.root_completed.add(address)
        if next_pc is not None:
            self.edges.add((address, next_pc))
        self.last_completed = insn
        self.pending = None

    def branch_info(self, insn):
        method = getattr(self.backend, "branch_target", None)
        if method:
            info = method(insn["address"], self.read_reg, self.checked_read)
            if isinstance(info, dict):
                if self.captured is not None and info.get("imported"):

                    for thunk in info.get("thunk_chain", []):
                        pc, branch = as_int(thunk["entry"]), as_int(thunk["branch"])
                        for _ in range(4):
                            item = self.backend.instruction(pc)
                            if item is None:
                                self.fail("snapshot_code_mismatch", address=hex_addr(pc), reason="missing import thunk instruction")
                            self.captured.verify_code(pc, item["size"], item)
                            if pc == branch:
                                break
                            pc += item["size"]
                        else:
                            self.fail("snapshot_code_mismatch", address=hex_addr(branch), reason="inconsistent thunk chain")
                    slot = info.get("pointer_address")
                    if slot is not None:
                        actual_target = int.from_bytes(self.checked_read(as_int(slot), 8), "little")
                        if not actual_target:
                            self.fail("unresolved_callback", pointer_address=hex_addr(as_int(slot)), target=hex_addr(0),
                                      symbol=info.get("symbol"), reason="captured import pointer is null")
                        if self.backend.local_function(actual_target):
                            return {"target": actual_target, "imported": False, "pointer_address": slot,
                                    "symbol": None, "identity_source": "captured pointer redirects to local code"}
                        info = dict(info, runtime_pointer_value=hex_addr(actual_target),
                                    identity_source="IDB import identity; external runtime implementation is modeled")
                if info.get("imported") and info.get("pointer_address") in self.modified_import_slots:
                    self.fail("modified_import_pointer", address=hex_addr(info["pointer_address"]),
                              symbol=info.get("symbol"), reason="an executed write invalidated this IDB import binding")
                return info
        return {"target": insn.get("direct_target"), "symbol": insn.get("symbol"),
                "imported": bool(insn.get("imported", False))}

    def normalized_symbol(self, symbol):
        if not isinstance(symbol, str) or not symbol:
            return None
        symbol = symbol.rsplit("!", 1)[-1]
        for prefix in ("__imp_", "_imp__"):
            if symbol.startswith(prefix):
                symbol = symbol[len(prefix):]
        if symbol in MODEL_ALIASES:
            return MODEL_ALIASES[symbol]
        if symbol.startswith("_") and symbol[1:] in DEFAULT_MODELS:
            symbol = symbol[1:]
        return symbol if symbol in DEFAULT_MODELS else None

    def model_call(self, name):
        dest, src, count = (self.read_reg(reg) for reg in ENGINE_ARG_REGS[:3])
        if self.captured is not None and name == "_errno":
            self.fail("snapshot_runtime_state_missing", model=name,
                      reason="the captured process's thread-local errno address is not modeled")
        if name in TERMINAL_MODELS:
            exception = {"cpp_throw": "C++ exception (type unresolved)", "throw_length_error": "std::length_error",
                         "throw_bad_alloc": "std::bad_alloc", "throw_out_of_range": "std::out_of_range",
                         "throw_invalid_argument": "std::invalid_argument"}.get(name)
            self.fail("cpp_exception" if exception else "runtime_abort", model=name,
                      exception=exception, unwind_supported=False,
                      arguments=[hex_addr(dest), hex_addr(src)])
        if name in HEAP_MODELS:
            if name in ("malloc", "operator_new", "operator_new_array"):
                result = self.heap_allocate(dest, name)
            elif name == "calloc":
                result = self.heap_allocate(dest * src, name, zero=True)
            elif name == "realloc":
                result = self.heap_reallocate(dest, src)
            elif name in ("free", "operator_delete", "operator_delete_array"):
                self.heap_free(dest, name)
                return  
            elif name == "_msize":
                result = self.owned_heap_block(dest, name).size
            else:
                result = self.errno_address()
        elif name in ("memcpy", "memmove", "memset", "memcmp", *WIDE_MODELS):
            width = 2 if name.startswith("wmem") else 1
            byte_count = count * width
            if byte_count > self.limits.max_memory:
                self.fail("model_limit", model=name, length=count, bytes=byte_count)
            if name in ("memcpy", "memmove", "wmemcpy", "wmemmove"):
                if name in ("memcpy", "wmemcpy") and byte_count and dest < src + byte_count and src < dest + byte_count:
                    self.fail("undefined_model_input", model=name, reason="overlapping memcpy ranges")
                self.copy_bytes(dest, src, byte_count)
                result = dest
            elif name in ("memset", "wmemset"):
                content = (src & ((1 << (width * 8)) - 1)).to_bytes(width, "little")
                self.checked_write(dest, content * count)
                result = dest
            else:
                left, right = self.checked_read(dest, byte_count), self.checked_read(src, byte_count)
                result = 0
                for offset in range(0, byte_count, width):
                    if offset % 4096 == 0:
                        self.poll_model(name)
                    a = int.from_bytes(left[offset:offset + width], "little")
                    b = int.from_bytes(right[offset:offset + width], "little")
                    if a != b:
                        result = a - b
                        break
        else:
            width = 2 if name == "wcslen" else 1
            result = None
            for i in range(min(self.limits.max_memory 
                if i % 256 == 0:
                    self.poll_model(name)
                if self.checked_read(dest + i * width, width) == b"\0" * width:
                    result = i
                    break
            if result is None:
                self.fail("model_limit", model=name, reason="terminator not found within scan budget")
        self.write_reg("rax", result & U64_MASK)

    def poll_model(self, name):
        if time.monotonic() >= self.deadline:
            self.fail("timeout", model=name)
        if self.cancel and self.cancel():
            self.fail("cancelled", model=name)

    def code_hook(self, uc, address, size, user_data):
        if self.stop_info is not None:
            uc.emu_stop()
            return
        try:
            self._code(address, size)
        except EmulationStop:
            pass
        except Exception as exc:
            self.stop("hook_error", error=f"code hook: {type(exc).__name__}: {exc}")

    def _code(self, address, size):
        previous = self.pending
        self.commit_pending(address)
        if address == self.sentinel:
            self.uc.emu_stop()
            return
        if self.attempted >= self.limits.max_instructions:
            self.fail("instruction_limit")
        if self.attempted % 128 == 0:
            if time.monotonic() >= self.deadline:
                self.fail("timeout")
            if self.cancel and self.cancel():
                self.fail("cancelled")
        insn = self.backend.instruction(address)
        if not insn or insn["size"] != size:
            self.fail("unknown_or_mismatched_code", address=hex_addr(address), unicorn_size=size)
        if self.captured is not None:
            self.captured.verify_code(address, size, insn)
        insn = dict(insn, address=address)
        mnem = insn["mnemonic"].lower().split()[-1]
        if self.captured is not None:
            text = insn.get("text", mnem).split(";", 1)[0].lower()

            text = re.sub(r"\b(?:cs|ds|es|ss)\s*:", "", text)
            uncaptured = (mnem.startswith(("f", "v", "xsave", "xrstor")) or
                          mnem in ("emms", "rdpkru", "wrpkru", "rdfsbase", "rdgsbase", "wrfsbase", "wrgsbase",
                                   "sgdt", "sidt", "sldt", "str", "lar", "lsl") or
                          mnem != "nop" and re.search(r"\b(?:mm[0-7]|st[0-7]?|ymm\d+|zmm\d+|k[0-7]|cs|ds|es|ss|fs|gs)\b", text))
            if uncaptured:
                self.fail("uncaptured_processor_state", instruction=insn.get("text", mnem),
                          reason="snapshot captures GP registers, flags, MXCSR and XMM0..15; this instruction needs additional state")
        if not self.frames:
            self.fail("unexpected_control_flow", address=hex_addr(address))
        owner = insn.get("owner")
        if owner != self.frames[-1]["owner"]:
            previous_mnem = previous["mnemonic"].lower().split()[-1] if previous else ""
            if previous_mnem in ("jmp", "b") and self.limits.local_calls and self.backend.local_function(address):
                self.frames[-1]["owner"] = owner
            else:
                self.fail("unexpected_function_transition", address=hex_addr(address), owner=hex_addr(owner or 0))
        self.attempted += 1
        if address in self.root_all:
            self.root_attempted.add(address)
        row = {"step": self.attempted, "address": hex_addr(address), "text": insn.get("text", mnem)}
        if len(self.trace_head) < self.limits.trace_limit:
            self.trace_head.append(row)
        self.trace_tail.append(row)
        if insn.get("environment") or mnem in ENGINE_ENV_OPS:
            self.fail("environment_dependent_instruction", instruction=insn.get("text", mnem))
        if mnem == "call":
            info = self.branch_info(insn)
            target = info.get("target")
            symbol = info.get("symbol")
            model = self.normalized_symbol(symbol) if info.get("imported") else None
            call = {"site": hex_addr(address), "target": hex_addr(target) if target is not None else None,
                    "symbol": symbol, "depth": len(self.frames), "modeled": False,
                    "arguments": {reg: hex_addr(self.read_reg(reg)) for reg in ENGINE_ARG_REGS}}
            for key in ("identity_source", "thunk_chain", "pointer_address", "runtime_pointer_value"):
                if key in info:
                    call[key] = info[key]
            if len(self.calls) < 256:
                self.calls.append(call)
            if model in self.limits.models:
                call["modeled"], call["model"] = True, model
                self.modeled += 1
                if self.read_reg("rsp") % 16 != 0 and "misaligned_call_stack" not in self.warnings:
                    self.warnings.append("misaligned_call_stack")
                self.active_model = model
                self.poll_model(model)
                self.model_call(model)
                self.poll_model(model)
                self.active_model = None
                call["rax_after"] = hex_addr(self.read_reg("rax"))
                self.pending = insn
                self.commit_pending(address + size)
                self.resume_at = address + size
                self.write_reg("rip", self.resume_at)
                self.uc.emu_stop()
                return
            if not self.limits.local_calls or target is None or not self.backend.local_function(target):
                if not info.get("imported") and info.get("pointer_address") is not None:
                    slot = as_int(info["pointer_address"])
                    binding = self.region_label(slot, 8)
                    block = next((b for b in self.blocks if b.contains(slot, 8)), None)
                    if block is not None:
                        binding["argument_indices"] = list(block.argument_indices)
                    prefix = self.trace_head[:-1]
                    straight = (len(self.trace_head) == self.attempted and len(self.frames) == 1 and
                                self.frames[0]["owner"] == self.entry and not self.calls[:-1] and
                                all(not re.match(r"\s*(?:j\w+|loop\w*|call|ret\w*)\b", row["text"], re.I)
                                    for row in prefix))
                    self.fail("unresolved_callback", instruction=insn.get("text", mnem), target=call["target"],
                              pointer_address=hex_addr(slot), binding=binding, symbol=symbol,
                              unconditional_prefix=straight,
                              reason="callback pointer is null" if target == 0 else "callback target is not an executable local function entry",
                              next_step="Use an IDB object, execute its initializer, supply target_ea, or capture paused caller state")
                self.fail("unsupported_call", instruction=insn.get("text", mnem), target=call["target"], symbol=symbol,
                          available_model=model, model_disabled=model is not None and model not in self.limits.models)
            if len(self.frames) >= self.limits.max_call_depth:
                self.fail("call_depth_limit", target=call["target"])
            rsp = self.read_reg("rsp")
            if rsp % 16 != 0 and "misaligned_call_stack" not in self.warnings:
                self.warnings.append("misaligned_call_stack")
            self.frames.append({"owner": target, "return": address + size, "stack": rsp - 8})
        elif mnem in ("ret", "retn"):
            rsp = self.read_reg("rsp")
            target = int.from_bytes(self.checked_read(rsp, 8), "little")
            expected = self.frames[-1]
            if target != expected["return"] or rsp != expected["stack"]:
                self.fail("invalid_return_state", return_address=hex_addr(target),
                          expected_return=hex_addr(expected["return"]), rsp=hex_addr(rsp),
                          expected_rsp=hex_addr(expected["stack"]))
            self.frames.pop()
        elif mnem == "jmp":
            info = self.branch_info(insn)
            if info.get("imported"):
                model = self.normalized_symbol(info.get("symbol"))
                call = {"site": hex_addr(address), "target": None,
                        "symbol": info.get("symbol"), "tail": True, "modeled": False,
                        "depth": len(self.frames),
                        "arguments": {reg: hex_addr(self.read_reg(reg)) for reg in ENGINE_ARG_REGS}}
                for key in ("identity_source", "thunk_chain", "pointer_address", "runtime_pointer_value"):
                    if key in info:
                        call[key] = info[key]
                if len(self.calls) < 256:
                    self.calls.append(call)
                if model in self.limits.models:
                    rsp = self.read_reg("rsp")
                    expected = self.frames[-1]
                    target = int.from_bytes(self.checked_read(rsp, 8), "little")
                    if rsp != expected["stack"] or target != expected["return"]:
                        self.fail("invalid_return_state", reason="tail import model lacks a valid caller return frame")
                    call["modeled"], call["model"] = True, model
                    self.modeled += 1
                    self.active_model = model
                    self.poll_model(model)
                    self.model_call(model)
                    self.poll_model(model)
                    self.active_model = None
                    call["rax_after"] = hex_addr(self.read_reg("rax"))
                    self.frames.pop()
                    self.write_reg("rsp", rsp + 8)
                    self.pending = insn
                    self.commit_pending(target)
                    self.resume_at = target
                    self.write_reg("rip", target)
                    self.uc.emu_stop()
                    return
                self.fail("unsupported_tail_call", symbol=info.get("symbol"),
                          target=hex_addr(info["target"]) if info.get("target") is not None else None,
                          available_model=model, model_disabled=model is not None and model not in self.limits.models)
            elif info.get("pointer_address") is not None and not info.get("target"):
                slot = as_int(info["pointer_address"])
                self.fail("unresolved_callback", instruction=insn.get("text", mnem), target=hex_addr(0),
                          pointer_address=hex_addr(slot), binding=self.region_label(slot, 8), tail=True,
                          unconditional_prefix=False, reason="tail callback pointer is null")
        self.pending = insn

    def run(self):
        self.setup()
        before = self.snapshot()
        self.started = time.monotonic()
        self.deadline = self.started + self.limits.timeout_ms / 1000.0
        error = None
        try:
            for kind, callback in ((self.u.UC_HOOK_CODE, self.code_hook),
                                   (self.u.UC_HOOK_MEM_READ | self.u.UC_HOOK_MEM_WRITE, self.memory_hook),
                                   (self.u.UC_HOOK_MEM_INVALID, self.invalid_memory_hook),
                                   (self.u.UC_HOOK_INTR, self.interrupt_hook),
                                   (self.u.UC_HOOK_INSN_INVALID, self.invalid_instruction_hook)):
                self.hooks.append(self.uc.hook_add(kind, callback))
            start = self.entry
            while self.stop_info is None:
                remaining = self.deadline - time.monotonic()
                if remaining <= 0:
                    self.stop("timeout")
                    break
                self.resume_at = None
                self.uc.emu_start(start, self.sentinel, timeout=max(1, int(remaining * 1000000)))
                pc = self.read_reg("rip")
                if self.stop_info is not None:
                    break
                if pc == self.sentinel:
                    if self.pending and self.pending["mnemonic"].lower().split()[-1] in ("ret", "retn"):
                        self.commit_pending(pc)
                    if not self.frames and self.read_reg("rsp") == self.initial_rsp + 8 and self.last_completed:
                        self.stop_info = {"kind": "returned", "pc": hex_addr(pc)}
                    else:
                        self.stop("invalid_return_state")
                    break
                if self.resume_at is not None:
                    start = self.resume_at
                    continue
                timed_out = False
                try:
                    timed_out = bool(self.uc.query(self.u.UC_QUERY_TIMEOUT))
                except (self.u.UcError, AttributeError):
                    timed_out = time.monotonic() >= self.deadline
                self.stop("timeout" if timed_out else "unexpected_stop")
        except self.u.UcError as exc:
            error = str(exc)
            if self.stop_info is None:
                self.stop("emulator_error", error=error)
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            if self.stop_info is None:
                self.stop("engine_error", error=error)
        finally:
            for handle in reversed(self.hooks):
                try:
                    self.uc.hook_del(handle)
                except self.u.UcError:
                    pass
            self.hooks.clear()
        elapsed = (time.monotonic() - self.started) * 1000
        if self.captured is not None:
            try:
                self.captured.assert_stopped()
            except Exception as exc:
                self.stop_info = {"kind": "snapshot_source_changed", "pc": hex_addr(self.read_reg("rip")),
                                  "error": f"{type(exc).__name__}: {exc}"}
        after = self.snapshot()
        returned = self.stop_info["kind"] == "returned"
        violations = []
        if returned:
            for reg in (*ENGINE_NONVOLATILE, *(f"xmm{i}" for i in range(6, 16))):
                if before[reg] != after[reg]:
                    violations.append(reg)
            if self.read_reg("eflags") & (1 << 10):
                violations.append("direction_flag")
            if (int(before["mxcsr"], 16) ^ int(after["mxcsr"], 16)) & 0xFFC0:
                violations.append("mxcsr_control")
        result = {"status": self.stop_info["kind"], "normal_return": returned, "stop": self.stop_info,
                  "elapsed_ms": round(elapsed, 3), "instructions": {"attempted": self.attempted,
                  "completed": self.completed, "modeled_calls": self.modeled,
                  "last_step_may_be_partial": not returned and (self.pending is not None or self.active_model is not None)},
                  "registers_before": before, "registers_after": after, "fault_registers": self.fault_context,
                  "arguments": self.arguments, "blocks": [self.block_report(b) for b in self.blocks],
                  "heap": self.heap_report(), "object_views": self.object_views(),
                  "coverage": {"root_completed_addresses": sorted(self.root_completed),
                  "root_attempted_addresses": sorted(self.root_attempted), "root_total": len(self.root_all),
                  "root_percent": round(100 * len(self.root_completed) / len(self.root_all), 2) if self.root_all else None,
                  "edges": [list(edge) for edge in sorted(self.edges)],
                  "meaning": "completed root instructions in this concrete run; modeled calls are identified separately"},
                  "trace_head": self.trace_head, "trace_tail": list(self.trace_tail), "calls": self.calls,
                  "masked_padding_reads": self.masked_padding_reads,
                  "memory_events": self.events, "memory_event_count": self.memory_event_count,
                  "recent_reads": list(self.read_history), "abi_violations": violations,
                  "warnings": self.warnings, "emulator_error": error,
                  "global_changes": self.global_report(), "return_value": self.return_report() if returned else None,
                  "missing_state": self.missing_state() if not returned else None}
        if self.captured is not None:
            result["snapshot_input"] = self.captured.export()
            result["snapshot_changes"] = self.captured.changes()
            result["input_origin"] = "paused debugger capture" if self.snapshot_source is not None else "captured memory replay"
        if not returned:
            result["partial_state_warning"] = "A stopping memory hook may leave effects from the current instruction. Partial state is not a return value."
        return result

    def missing_state(self):
        address = self.stop_info.get("address")
        result = {"instruction": self.trace_tail[-1] if self.trace_tail else None,
                  "explanation": self.stop_info["kind"]}
        if address is not None:
            addr = as_int(address)
            candidates = []
            for read in reversed(self.read_history):
                if read.get("size") == 8 and "value" in read:
                    value = as_int(read["value"])
                    if value == addr or value == 0 and addr < 4096:
                        candidates.append(read)
                        if len(candidates) >= 6:
                            break
            if candidates:
                result["possible_pointer_sources"] = candidates
                result["explanation"] = "Recent 8-byte reads contain this address (or a null base). These are candidates, not proven dataflow. Initialize the matching pointer graph or capture the real caller state."
        return result

    def global_report(self):
        changes = []
        for address, old in sorted(self.global_before.items()):
            new = self.uc.mem_read(address, 1)[0]
            if new != old and len(changes) < 512:
                changes.append({"address": hex_addr(address), "before": old, "after": new})
        return {"tracked_bytes": len(self.global_before), "write_bytes_observed": self.global_written_bytes,
                "preview": changes, "tracking_truncated": self.global_tracking_truncated,
                "preview_limit": 512, "origin": "paused memory snapshot" if self.captured is not None else "fresh IDB image snapshot for this case"}

    def block_report(self, block):
        after = bytes(self.uc.mem_read(block.address, block.size))
        changed_count = 0
        ranges = []
        start = None
        for i in range(block.size + 1):
            changed = i < block.size and block.before[i] != after[i]
            if changed:
                changed_count += 1
                if start is None:
                    start = i
            elif start is not None:
                if len(ranges) < 128:
                    ranges.append({"offset": start, "length": i - start,
                                   "before_hex": block.before[start:min(i, start + 64)].hex(),
                                   "after_hex": after[start:min(i, start + 64)].hex(),
                                   "truncated": i - start > 64})
                start = None
        initialized = bytes(block.initialized) if block.initialized is not None else b"\x01" * block.size
        prefix = initialized.find(b"\0")
        preview = after[:min(512, block.size if prefix < 0 else prefix)]
        return {"name": block.name, "address": hex_addr(block.address), "size": block.size,
                "argument_indices": block.argument_indices, "readonly": block.readonly,
                "storage": block.storage, "live": block.live, "origin": block.origin,
                "allocator": block.allocator if block.storage == "heap" else None,
                "freed_at": block.freed_at, "initialized_bytes": sum(initialized),
                "initialized_mask_hex": initialized[:4096].hex(),
                "raw_bytes_are_not_all_defined": not all(initialized),
                "before_hex": block.before[:4096].hex(), "after_hex": after[:4096].hex(),
                "preview_truncated": block.size > 4096, "changed_bytes": changed_count,
                "changed_ranges": ranges, "changed_ranges_truncated": sum(r["length"] for r in ranges) < changed_count,
                "before_sha256": hashlib.sha256(block.before).hexdigest(),
                "after_sha256": hashlib.sha256(after).hexdigest(),
                "string_previews": preview_strings(preview) if block.live else {}}

    def heap_report(self):
        blocks = [b for b in self.blocks if b.storage == "heap"]
        errno = self.errno_value if self.errno_block is None else int.from_bytes(
            self.uc.mem_read(self.errno_block.address, 4), "little")
        return {"allocations": [self.block_report(b) for b in blocks], "events": self.heap_events,
                "event_count": self.heap_event_count, "events_truncated": self.heap_event_count > len(self.heap_events),
                "allocation_count": len(blocks), "live_bytes": sum(b.size for b in blocks if b.live),
                "reserved_bytes": sum(max(1, b.size) for b in blocks),
                "input_and_heap_reserved_bytes": self.memory_reserved, "errno": errno,
                "policy": "Private Windows CRT model; malloc bytes are undefined until written. Freed addresses stay quarantined; cumulative memory and allocation budgets can produce modeled allocation failure. No custom new-handler or CRT debug heap."}

    def inspect_accessible(self, address, size, require_initialized=True):
        if size < 0 or size > self.limits.max_memory or address < 0 or address + size > 1 << 64:
            return False
        block = next((b for b in self.blocks if b.contains(address, size)), None)
        if block is not None:
            offset = address - block.address
            if not block.live or (require_initialized and block.initialized is not None and
                                  not all(block.initialized[offset:offset + size])):
                return False
        elif self.captured is not None:
            if size and any(base not in self.captured.pages or not self.captured.pages[base]["readable"]
                            for base in range(address & ~4095, ((address + size - 1) & ~4095) + 1, 4096)):
                return False
        elif self.stack_base <= address and address + size <= self.stack_end:
            offset = address - self.stack_base
            if require_initialized and not all(self.stack_initialized[offset:offset + size]):
                return False
        elif not self.backend.readable(address, size):
            return False
        return True

    def inspect_bytes(self, address, size):
        """Read report data without changing execution status or inventing missing bytes."""
        if not self.inspect_accessible(address, size):
            return None
        try:
            return bytes(self.uc.mem_read(address, size))
        except self.u.UcError:
            return None

    def object_views(self):
        views = []
        for hint in self.analysis.get("object_hints", []):
            if hint.get("kind") != "msvc_basic_string" or hint.get("confidence") != "strong_pattern":
                continue
            index, width = hint.get("index"), hint.get("char_width")
            if not isinstance(index, int) or not 1 <= index <= len(self.arguments) or width not in (1, 2):
                continue
            if (hint.get("size_offset"), hint.get("capacity_offset"), hint.get("buffer_offset"),
                    hint.get("inline_capacity")) != (16, 24, 0, 16 
                continue
            address = as_int(self.arguments[index - 1]["value_bits"])
            view = {"kind": "msvc_basic_string", "argument": index, "address": hex_addr(address),
                    "char_width": width, "layout_source": "ctree pattern hypothesis", "valid_layout": False}
            views.append(view)
            header = self.inspect_bytes(address + 16, 16)
            if header is None:
                view["reason"] = "object header is outside defined live memory"
                continue
            length, capacity = struct.unpack("<QQ", header)
            view.update(length=length, capacity=capacity)
            small = 16 
            if length > capacity or capacity < small:
                view["reason"] = "size/capacity invariant does not match the candidate layout"
                continue
            pointer_data = self.inspect_bytes(address, 8) if capacity != small else None
            if capacity != small and pointer_data is None:
                view["reason"] = "heap data pointer is undefined or inaccessible"
                continue
            pointer = address if capacity == small else int.from_bytes(pointer_data, "little")
            view.update(data_address=hex_addr(pointer), storage="inline" if capacity == small else "heap")
            if capacity > self.limits.max_memory 
                view["reason"] = "capacity exceeds the bounded object inspector"
                continue
            if not self.inspect_accessible(pointer, (capacity + 1) * width, require_initialized=False):
                view["reason"] = "advertised capacity does not fit live modeled backing storage"
                continue
            if not self.inspect_accessible(pointer, (length + 1) * width):
                view["reason"] = "used characters or terminator include undefined or inaccessible bytes"
                continue
            terminator = self.inspect_bytes(pointer + length * width, width)
            if terminator != b"\0" * width:
                view["reason"] = "string terminator is missing, undefined, or inaccessible"
                continue
            data = self.inspect_bytes(pointer, min(length, 256) * width)
            if data is None:
                view["reason"] = "string data is outside defined live memory"
                continue
            view.update(valid_layout=True, terminated=True, preview_truncated=length > 256,
                        hex_preview=data.hex(), text=data.decode("utf-16le" if width == 2 else "utf-8", errors="backslashreplace"))
        return views

    def return_report(self):
        rax, xmm = self.read_reg("rax"), self.read_reg("xmm0")
        signature = self.analysis.get("signature") or {}
        kind = signature.get("return_kind")
        size = signature.get("return_size", signature.get("return_size_bytes", 8))
        result = {"raw_rax": hex_addr(rax), "raw_xmm0": hex_addr(xmm), "kind": kind or "unknown", "typed": None}
        if kind in ("f32", "f64"):
            width = 4 if kind == "f32" else 8
            value = struct.unpack("<f" if width == 4 else "<d", (xmm & ((1 << (width * 8)) - 1)).to_bytes(width, "little"))[0]
            result["typed"] = value if math.isfinite(value) else str(value)
        elif kind == "int" and size in (1, 2, 4, 8):
            value = rax & ((1 << (size * 8)) - 1)
            if signature.get("return_signed") and value & (1 << (size * 8 - 1)):
                value -= 1 << (size * 8)
            result["typed"] = value
        elif kind == "pointer":
            result["typed"] = hex_addr(rax)
        if kind != "void":
            for b in self.blocks:
                if b.address <= rax < b.end:
                    available = min(512, b.end - rax)
                    if b.initialized is not None:
                        offset = rax - b.address
                        undefined = bytes(b.initialized[offset:offset + available]).find(b"\0")
                        if undefined >= 0:
                            available = undefined
                    content = self.inspect_bytes(rax, available)
                    if content is None or available == 0:
                        result["pointer"] = {"block": b.name, "offset": rax - b.address,
                                             "live": b.live, "reason": "freed or undefined memory; no string inferred"}
                        break
                    result["pointer"] = {"block": b.name, "offset": rax - b.address,
                                         "hex_preview": content[:64].hex(), "strings": preview_strings(content)}
                    break
        return result

def preview_strings(data):
    result = {}
    first = data.split(b"\0", 1)[0]
    if first:
        try:
            text = first.decode("utf-8")
            if all(ch.isprintable() or ch in "\r\n\t" for ch in text):
                result["utf8"] = text
        except UnicodeDecodeError:
            pass
    end = 0
    while end + 1 < len(data) and data[end:end + 2] != b"\0\0":
        end += 2
    if end:
        try:
            text = data[:end].decode("utf-16le")
            if all(ch.isprintable() or ch in "\r\n\t" for ch in text):
                result["utf16le"] = text
        except UnicodeDecodeError:
            pass
    return result

def _initialization_failure(analysis, reports, kind, reason):
    attempted = sum(row["execution"].get("instructions", {}).get("attempted", 0) for row in reports)
    completed = sum(row["execution"].get("instructions", {}).get("completed", 0) for row in reports)
    return {"status": kind, "normal_return": False, "return_value": None,
            "stop": {"kind": kind, "reason": reason, "target_was_executed": False},
            "blocks": reports[-1]["execution"].get("blocks", []) if reports else [],
            "instructions": {"attempted": 0, "completed": 0},
            "initialization_instructions": {"attempted": attempted, "completed": completed},
            "initialization": reports,
            "coverage": {"root_completed_addresses": [], "root_attempted_addresses": [], "edges": [],
                         "root_total": len(analysis.get("root_addresses", [])), "root_percent": 0.0}}

def run_case(backend, plan, limits=None, analysis=None, cancel=None, snapshot_source=None):
    """Execute real initializer calls and the target in one private emulator image."""
    limits = Limits.parse(limits)
    normalized = normalize_plan(plan, limits)
    if analysis is None:
        root = backend.root_addresses()
        analysis = {"entry": backend.entry, "root_addresses": root}
    helper = backend.prepare_emulator()
    try:
        reports, previous, used = [], None, 0
        deadline = time.monotonic() + limits.timeout_ms / 1000.0
        for item in normalized.get("initializers", []):
            if not backend.local_function(item["entry"]):
                raise ValueError(f"Initializer {hex_addr(item['entry'])} is not a local function entry")
            remaining = int((deadline - time.monotonic()) * 1000)
            if remaining <= 0 or used >= limits.max_instructions:
                return _initialization_failure(analysis, reports, "initializer_failed", "case execution budget exhausted")
            phase_plan = {"blocks": plan.get("blocks", []), "args": item["args"]}
            phase_analysis = {"entry": item["entry"], "root_addresses": []}
            signature_reader = getattr(backend, "signature", None)
            if signature_reader:
                signature = signature_reader(item["entry"])
                signature = signature[0] if isinstance(signature, tuple) else signature
                phase_analysis["signature"] = signature

                if "validate_case_signature" in globals():
                    validate_case_signature(phase_plan, phase_analysis)
            phase_limits = dataclasses.replace(limits, timeout_ms=max(1, remaining),
                                                max_instructions=limits.max_instructions - used)
            engine = Engine(helper.uc, helper.allocEmuMem, backend, phase_analysis, phase_plan,
                            phase_limits, cancel, previous=previous)
            execution = engine.run()
            raw_return = as_int(execution.get("registers_after", {}).get("rax", 0))
            passed = (execution.get("normal_return", False) and
                      (item["success"] is None or raw_return & item["success"]["mask"] == item["success"]["value"]))
            reports.append({"entry": hex_addr(item["entry"]), "label": item["label"],
                            "success_predicate": item["success"], "accepted": passed, "execution": execution})
            used += execution.get("instructions", {}).get("attempted", 0)
            previous = engine
            if not passed:
                status = "cancelled" if execution["status"] == "cancelled" else "initializer_failed"
                reason = ("initializer did not return normally" if not execution.get("normal_return")
                          else "initializer return value failed its success predicate")
                return _initialization_failure(analysis, reports, status, reason)
        remaining = int((deadline - time.monotonic()) * 1000)
        if reports and (remaining <= 0 or used >= limits.max_instructions):
            return _initialization_failure(analysis, reports, "initializer_failed", "no execution budget remains for target")
        root_limits = (dataclasses.replace(limits, timeout_ms=max(1, remaining),
                                           max_instructions=limits.max_instructions - used) if reports else limits)
        engine = Engine(helper.uc, helper.allocEmuMem, backend, analysis, plan, root_limits, cancel,
                        previous=previous, snapshot_source=snapshot_source)
        result = engine.run()
        if reports:
            result["initialization"] = reports
            result["initialization_instructions"] = {
                "attempted": used,
                "completed": sum(row["execution"]["instructions"]["completed"] for row in reports)}
            result["input_origin"] = "explicit inputs followed by actual initializer execution"
        return result
    finally:
        release = getattr(backend, "release_emulator", None)
        if release:
            release(helper)

"""Bounded copy-on-write replay of memory from a suspended debugger.

No target execution, debugger writes, or invented missing pages occur here.
Executable instructions are checked against the selected IDB before execution.
"""

def normalize_snapshot_plan(raw, limits):
    strict_keys(raw, {"registers", "pages", "metadata", "max_pages"}, "snapshot")
    regs = raw.get("registers")
    required = set(ENGINE_GP_REGS) | {"eflags", "mxcsr"} | {f"xmm{i}" for i in range(16)}
    strict_keys(regs, required, "snapshot.registers")
    if set(regs) != required:
        raise ValueError("snapshot.registers is missing " + ", ".join(sorted(required - set(regs))))
    registers = {}
    for key, value in regs.items():
        width = 128 if key.startswith("xmm") else 32 if key in ("eflags", "mxcsr") else 64
        registers[key] = bounded_int(value, 0, (1 << width) - 1, "snapshot." + key)
    if registers["rsp"] < 0x1000 or registers["rsp"] & 7:
        raise ValueError("snapshot.rsp must be a non-null, 8-byte aligned address")
    if registers["mxcsr"] & ~0xFFFF:
        raise ValueError("snapshot.mxcsr has reserved high bits")
    max_pages = bounded_int(raw.get("max_pages", 256), 1,
                            min(16384, limits.max_memory 
    pages = raw.get("pages", [])
    if not isinstance(pages, list) or len(pages) > max_pages:
        raise ValueError("snapshot.pages exceeds its page budget")
    normalized, seen = [], set()
    for page in pages:
        strict_keys(page, {"address", "hex", "readable", "writable", "executable", "permissions_known"},
                    "snapshot page")
        address = bounded_int(page.get("address"), 0x1000, U64_MASK - 4095, "snapshot page address")
        if address & 4095 or address in seen:
            raise ValueError("snapshot pages must be distinct and aligned to 4096 bytes")
        seen.add(address)
        content = page.get("hex")
        if not isinstance(content, str) or len(content) != 8192:
            raise ValueError("snapshot pages must contain exactly 4096 bytes of hexadecimal input")
        try:
            data = bytes.fromhex(content)
        except ValueError as exc:
            raise ValueError("Invalid snapshot page hexadecimal input") from exc
        if len(data) != 4096:
            raise ValueError("snapshot page data must be exactly 4096 bytes")
        flags = {key: page.get(key, True if key == "permissions_known" else None)
                 for key in ("readable", "writable", "executable", "permissions_known")}
        if any(not isinstance(value, bool) for value in flags.values()):
            raise ValueError("snapshot page permissions must be explicit booleans")
        normalized.append({"address": address, "data": data, **flags})
    metadata = raw.get("metadata", {})
    if not isinstance(metadata, dict):
        raise ValueError("snapshot.metadata must be an object")

    return {"registers": registers, "pages": normalized, "metadata": dict(metadata), "max_pages": max_pages}

class SnapshotMemory:
    PAGE_SIZE = 4096

    def __init__(self, engine, plan, source=None):
        self.engine, self.plan, self.source = engine, plan, source
        self.input_pages = {page["address"]: page for page in plan["pages"]}
        self.pages = {}
        self.code_checked = set()

    def allocate(self, size):
        """Place modeled allocations outside the complete captured address map."""
        e = self.engine
        ranges = (getattr(self.source, "mapped_ranges", None) if self.source is not None
                  else self.plan["metadata"].get("mapped_ranges"))
        if ranges is None:
            e.fail("snapshot_allocation_unavailable", size=size,
                   reason="a complete debugger memory map is required to avoid aliasing uncaptured live memory")
        if not isinstance(ranges, (list, tuple)) or len(ranges) > 65536:
            e.fail("snapshot_allocation_unavailable", reason="invalid captured address map")
        reserved = []
        for row in ranges:
            if not isinstance(row, (list, tuple)) or len(row) != 2:
                e.fail("snapshot_allocation_unavailable", reason="invalid address-map entry")
            start, end = as_int(row[0]), as_int(row[1])
            if not 0 <= start < end <= 1 << 64:
                e.fail("snapshot_allocation_unavailable", reason="invalid address-map extent")
            reserved.append((start, end))
        reserved.extend((start, end + 1) for start, end, _ in e.uc.mem_regions())
        reserved.extend((base, base + 4096) for base in self.input_pages)
        span = (max(1, size) + 4095) & ~4095
        address = 0x500000000000
        for start, end in sorted(reserved):
            if address + span <= start:
                break
            if address < end and start < address + span:
                address = (end + 4095) & ~4095
        if address + span >= 1 << 47:
            e.fail("snapshot_allocation_unavailable", reason="no bounded private allocation gap")
        e.uc.mem_map(address, span, e.u.UC_PROT_ALL)
        return address

    def assert_stopped(self):
        if self.source is not None:
            self.source.assert_stopped()

    def setup(self):
        e, regs = self.engine, self.plan["registers"]
        self.assert_stopped()
        if regs["rip"] != e.entry:
            raise ValueError("Snapshot RIP must equal the selected function entry")
        for name, value in regs.items():
            e.write_reg(name, value)
        e.initial_rsp = regs["rsp"]

        e.stack_base = max(0x1000, (e.initial_rsp & ~4095) - 0x40000)
        e.stack_end = min(1 << 64, (e.initial_rsp & ~4095) + 0x4000)
        e.stack_size = e.stack_end - e.stack_base
        e.stack_initialized = bytearray()
        self.ensure(e.initial_rsp, 8, "read")
        e.sentinel = int.from_bytes(e.uc.mem_read(e.initial_rsp, 8), "little")
        if e.sentinel < 0x1000 or e.sentinel == e.entry:
            raise ValueError("Captured stack has an invalid or self-recursive caller return address")
        e.frames = [{"owner": e.entry, "return": e.sentinel, "stack": e.initial_rsp}]
        self.ensure(e.entry, 1, "execute")
        for param in (e.analysis.get("parameters") or (e.analysis.get("signature") or {}).get("parameters") or []):
            i = int(param["index"]) - 1
            floating = param.get("kind") in ("f32", "f64")
            if i < 4:
                location = f"xmm{i}" if floating else ENGINE_ARG_REGS[i]
                value = regs[location]
            else:
                address = e.initial_rsp + 0x28 + (i - 4) * 8
                self.ensure(address, 8, "read")
                value = int.from_bytes(e.uc.mem_read(address, 8), "little")
                location = f"[entry_rsp+0x{address - e.initial_rsp:X}]"
            e.arguments.append({"index": i + 1, "kind": param.get("kind", "captured"),
                                "location": location, "value_bits": hex_addr(value), "source": "captured register/stack"})
        if e.initial_rsp % 16 != 8:
            e.warnings.append("captured_entry_stack_is_not_Windows_x64_aligned")

    def ensure(self, address, size, operation):
        e = self.engine
        if size <= 0:
            return
        if address < 0x1000 or address + size > 1 << 64:
            e.fail("snapshot_missing_memory", operation=operation, address=hex_addr(address), size=size)
        for base in range(address & ~4095, ((address + size - 1) & ~4095) + 1, 4096):
            if base not in self.pages:
                self.capture_page(base)
            page = self.pages[base]
            flag = {"read": "readable", "write": "writable", "execute": "executable"}[operation]
            if not page[flag]:
                e.fail("snapshot_permission_violation" if page["permissions_known"] else "snapshot_permissions_unknown",
                       operation=operation, address=hex_addr(address), size=size, page=hex_addr(base))
            if operation == "write" and (page["executable"] or
                    getattr(e.backend, "executable", lambda ea: False)(address)):
                e.fail("write_outside_model", operation="write", address=hex_addr(address), size=size,
                       reason="writes to executable snapshot pages are unsupported")
        if operation == "write" and not e.limits.allow_global_writes:
            e.fail("write_outside_model", operation="write", address=hex_addr(address), size=size,
                   reason="allow_global_writes is disabled for captured memory")

    def capture_page(self, base):
        e = self.engine
        if len(self.pages) >= self.plan["max_pages"] or e.memory_reserved + 4096 > e.limits.max_memory:
            e.fail("snapshot_limit", address=hex_addr(base), max_pages=self.plan["max_pages"])
        if any(start < base + 4096 and base < end for start, end in e.allocation_ranges):
            e.fail("snapshot_address_collision", address=hex_addr(base),
                   reason="captured address overlaps memory allocated by an emulated runtime model")
        if base in self.input_pages:
            page = dict(self.input_pages[base])
        elif self.source is not None:
            try:
                self.assert_stopped()
                permission = self.source.permissions(base, 4096)
                content = self.source.read_memory(base, 4096)
                self.assert_stopped()
                if not isinstance(content, (bytes, bytearray)) or len(content) != 4096:
                    raise ValueError("source did not return a complete page")
            except Exception as exc:
                e.fail("snapshot_capture_failed", address=hex_addr(base), error=f"{type(exc).__name__}: {exc}")
            if permission is None:
                page = {"readable": True, "writable": False,
                        "executable": bool(getattr(e.backend, "executable", lambda ea: False)(base)),
                        "permissions_known": False}
                if "snapshot_permissions_incomplete" not in e.warnings:
                    e.warnings.append("snapshot_permissions_incomplete")
            else:
                page = {"readable": bool(permission["read"]), "writable": bool(permission["write"]),
                        "executable": bool(permission["execute"]), "permissions_known": True}
            page.update(address=base, data=bytes(content))
        else:
            e.fail("snapshot_missing_memory", address=hex_addr(base),
                   reason="this page was not captured in the replay; no live source is attached")

        mapped = any(start <= base and base + 4095 <= end for start, end, _ in e.uc.mem_regions())
        try:
            if not mapped:
                e.uc.mem_map(base, 4096, e.u.UC_PROT_ALL)
            else:
                e.uc.mem_protect(base, 4096, e.u.UC_PROT_ALL)
            e.uc.mem_write(base, page["data"])
        except e.u.UcError as exc:
            e.fail("snapshot_mapping_failed", address=hex_addr(base), error=str(exc))
        self.pages[base] = page
        e.memory_reserved += 4096

    def verify_code(self, address, size, insn):
        if (address, size) in self.code_checked:
            return
        self.ensure(address, size, "execute")
        expected = insn.get("bytes")
        if isinstance(expected, str):
            expected = bytes.fromhex(expected)
        if not isinstance(expected, (bytes, bytearray)) or len(expected) != size:
            reader = getattr(self.engine.backend, "bytes_at", None)
            expected = reader(address, size) if reader else None
        actual = bytes(self.engine.uc.mem_read(address, size))
        if expected != actual:
            self.engine.fail("snapshot_code_mismatch", address=hex_addr(address),
                             captured=actual.hex(), idb=bytes(expected).hex() if expected is not None else None,
                             reason="captured executable bytes differ from the IDB; execution was stopped")
        self.code_checked.add((address, size))

    def export(self):

        metadata = dict(self.plan["metadata"])
        if self.source is not None and getattr(self.source, "mapped_ranges", None) is not None:
            metadata["mapped_ranges"] = [list(row) for row in self.source.mapped_ranges]
        return {"registers": {key: hex_addr(value) for key, value in self.plan["registers"].items()},
                "pages": [{"address": hex_addr(base), "hex": page["data"].hex(),
                           **{key: page[key] for key in ("readable", "writable", "executable", "permissions_known")}}
                          for base, page in sorted(self.pages.items())],
                "metadata": metadata, "max_pages": self.plan["max_pages"]}

    def changes(self):
        changes, total = [], 0
        for base, page in sorted(self.pages.items()):
            after = bytes(self.engine.uc.mem_read(base, 4096))
            before = page["data"]
            count = sum(a != b for a, b in zip(before, after))
            if count:
                total += count
                changes.append({"address": hex_addr(base), "changed_bytes": count,
                                "after_hex": after.hex()})
        return {"captured_pages": len(self.pages), "changed_bytes": total, "pages": changes,
                "meaning": "Private emulator changes only; the paused debuggee was not modified"}

"""Pinned, evidence-gated library input profiles.

No source is downloaded when this module runs in IDA. Decoded fixtures below
were produced by the actual pinned decoder, then verified with its formatter.
Matching a layout and preset does not prove a binary's exact source revision.
"""

import copy
import json

ZYDIS_ATT_PROFILE_ID = "zydis_e14a078_att_x64"
ZYDIS_PROFILE_COMMIT = "e14a07895136182a5b53e181eec3b1c6e0b434de"
ZYCORE_PROFILE_COMMIT = "dd2211a023c2e6d383709fcb401a92943cb5e6b1"
ZYDIS_PROFILE_SOURCES = (
    f"https://github.com/zyantific/zydis/blob/{ZYDIS_PROFILE_COMMIT}/src/FormatterATT.c",
    f"https://github.com/zyantific/zydis/blob/{ZYDIS_PROFILE_COMMIT}/src/Formatter.c",
    f"https://github.com/zyantific/zydis/blob/{ZYDIS_PROFILE_COMMIT}/include/Zydis/Internal/FormatterATT.h",
    f"https://github.com/zyantific/zydis/blob/{ZYDIS_PROFILE_COMMIT}/include/Zydis/DecoderTypes.h",
    f"https://github.com/zyantific/zycore-c/blob/{ZYCORE_PROFILE_COMMIT}/include/Zycore/String.h",
)
ZYDIS_FORMATTER_CALLBACKS = {
    432: "pre_instruction", 440: "post_instruction", 448: "format_instruction",
    456: "pre_operand", 464: "post_operand", 472: "format_operand_reg",
    480: "format_operand_mem", 488: "format_operand_ptr", 496: "format_operand_imm",
    504: "print_mnemonic", 512: "print_register", 520: "print_address_abs",
    528: "print_address_rel", 536: "print_disp", 544: "print_imm",
    552: "print_typecast", 560: "print_segment", 568: "print_prefixes", 576: "print_decorator",
}
ZYDIS_ATT_NULL_CALLBACKS = frozenset((432, 440, 456, 464, 552))

def _zydis_int(value):
    return isinstance(value, int) and not isinstance(value, bool)

def _zydis_qword(data, offset):
    return int.from_bytes(data[offset:offset + 8], "little")

def _zydis_body_matches(analysis):
    signature = analysis.get("signature") or {}
    parameters = analysis.get("parameters", signature.get("parameters"))
    if not isinstance(parameters, list) or len(parameters) != 3:
        return False
    if any(not isinstance(parameter, dict) or parameter.get("kind") not in ("pointer", "int") or
           parameter.get("size_bytes") != 8 for parameter in parameters):
        return False
    callbacks = {item.get("offset") for item in analysis.get("callback_slots", [])
                 if isinstance(item, dict) and item.get("index") == 1 and not item.get("path") and
                 _zydis_int(item.get("offset"))}
    if not {568, 504, 472, 480, 488, 496, 576}.issubset(callbacks):
        return False
    accesses = list(analysis.get("accesses", [])) + list(analysis.get("pointer_chains", []))
    if not any(isinstance(item, dict) and item.get("index") == 3 and item.get("path") == [0] and
               item.get("offset") == 25 and item.get("size") == 1 for item in accesses):
        return False
    return any(isinstance(item, dict) and item.get("index") == 3 and
               item.get("path") in ([8], [16]) and item.get("scale") == 104
               for item in analysis.get("address_scales", []))

def identify_zydis_att_candidates(analysis, read_bytes, callable_identity):
    """Validate complete ATT presets after a specific pre-union ABI fingerprint.

    read_bytes(ea, size) returns exact IDB bytes or None. callable_identity(ea)
    returns a verified local function identity or None. The selected root must
    itself occur in the preset's format_instruction slot; no private address is
    hardcoded or inferred from an arbitrary nearby function table.
    """
    if not isinstance(analysis, dict) or not _zydis_body_matches(analysis):
        return []
    entry = analysis.get("entry")
    if not _zydis_int(entry) or entry <= 0:
        return []
    scalar_template = bytes.fromhex(_ZYDIS_PROFILE_DATA["formatter_scalar_hex"])
    candidates, seen = [], set()
    for reference in analysis.get("root_data_references", [])[:64]:
        if not isinstance(reference, dict) or reference.get("verified") is not True:
            continue
        slot = reference.get("ref_ea")
        if reference.get("target_ea") != entry or not _zydis_int(slot) or slot < 448:
            continue
        base = slot - 448
        if base in seen or base <= 0 or base + 584 > 1 << 64:
            continue
        seen.add(base)
        raw = read_bytes(base, 584)
        if not isinstance(raw, (bytes, bytearray)) or len(raw) != 584:
            continue
        raw = bytes(raw)
        if _zydis_qword(raw, 448) != entry:
            continue
        scalars = bytearray(raw[:432])
        for offset in _ZYDIS_PROFILE_DATA["formatter_pointer_slots"]:
            scalars[offset:offset + 8] = bytes(8)
        if bytes(scalars) != scalar_template:
            continue
        strings_valid = True
        for row in range(4):
            offset = 80 + row * 88
            expected_string = base + offset + 8 if row == 2 else 0
            if (_zydis_qword(raw, offset) != expected_string or
                    _zydis_qword(raw, offset + 16) != 0 or _zydis_qword(raw, offset + 56) != 0):
                strings_valid = False
                break
            data_pointer = _zydis_qword(raw, offset + 64)
            expected_text = b"0x\0" if row == 2 else b"\0"
            if not data_pointer or read_bytes(data_pointer, len(expected_text)) != expected_text:
                strings_valid = False
                break
        if not strings_valid:
            continue
        bindings = []
        callbacks_valid = True
        for offset, name in ZYDIS_FORMATTER_CALLBACKS.items():
            target = _zydis_qword(raw, offset)
            if offset in ZYDIS_ATT_NULL_CALLBACKS:
                if target != 0:
                    callbacks_valid = False
                    break
                continue
            identity = callable_identity(target) if target else None
            if not isinstance(identity, dict) or identity.get("kind") != "local_function":
                callbacks_valid = False
                break
            bindings.append({"index": 1, "path": [], "offset": offset, "target_ea": target,
                             "target_verified": True, "target_identity": copy.deepcopy(identity),
                             "source_object": base,
                             "evidence": [f"complete ATT preset callback {name} at source+{offset:#x}"]})
        if not callbacks_valid:
            continue
        candidates.append({
            "kind": "zydis_att_formatter", "profile_id": ZYDIS_ATT_PROFILE_ID,
            "index": 1, "buffer_index": 2, "context_index": 3, "source_ea": base, "size": 584,
            "callback_bindings": bindings, "confidence": "strong_pattern",
            "evidence": ["separate context operands with stride104 and visible_count at instruction+25",
                         "ATT formatter callback dispatch at matching x64 field offsets",
                         "selected root occurs in the complete matching ATT constant preset",
                         "preset scalar fields, string views, optional null slots and all callable targets verified"],
            "version_match": "layout-and-preset fingerprint; exact binary version unproven",
            "profile_commit": ZYDIS_PROFILE_COMMIT, "zycore_commit": ZYCORE_PROFILE_COMMIT,
            "source_urls": list(ZYDIS_PROFILE_SOURCES),
        })
        if len(candidates) >= 4:
            break
    return candidates

def build_zydis_att_cases(analysis, max_cases=24):
    """Build coherent formatter, buffer, context and real decoded-fixture cases.

    The formatter callbacks come from the user's verified IDB preset. The
    decoded inputs come from the pinned decoder; no callback is stubbed or
    assigned a guessed address. The profile remains an ABI compatibility
    hypothesis until its results are checked against the embedded expectations.
    """
    if not _zydis_int(max_cases) or not 1 <= max_cases <= 128:
        raise ValueError("max_cases must be between 1 and 128")
    result = {"cases": [], "notes": [], "blockers": [], "truncated": False}
    if not _zydis_body_matches(analysis):
        return result
    candidates = []
    for candidate in analysis.get("profile_candidates", [])[:4]:
        if (not isinstance(candidate, dict) or candidate.get("profile_id") != ZYDIS_ATT_PROFILE_ID or
                candidate.get("confidence") != "strong_pattern" or candidate.get("index") != 1 or
                candidate.get("buffer_index") != 2 or candidate.get("context_index") != 3 or
                candidate.get("size") != 584 or not _zydis_int(candidate.get("source_ea")) or
                not 0 < candidate["source_ea"] < (1 << 64) - 584 or not candidate.get("evidence")):
            continue
        bindings = candidate.get("callback_bindings")
        if not isinstance(bindings, list):
            continue
        found = {}
        valid = True
        for binding in bindings:
            if not isinstance(binding, dict):
                valid = False
                break
            identity = binding.get("target_identity")
            offset, target = binding.get("offset"), binding.get("target_ea")
            if (not _zydis_int(offset) or offset not in ZYDIS_FORMATTER_CALLBACKS or
                    offset in ZYDIS_ATT_NULL_CALLBACKS or offset in found or
                    binding.get("index") != 1 or binding.get("path") != [] or
                    binding.get("source_object") != candidate["source_ea"] or
                    binding.get("target_verified") is not True or not _zydis_int(target) or
                    not 0 < target < 1 << 64 or not isinstance(identity, dict) or
                    identity.get("kind") != "local_function"):
                valid = False
                break
            found[offset] = target
        if (not valid or set(found) != set(ZYDIS_FORMATTER_CALLBACKS) - ZYDIS_ATT_NULL_CALLBACKS or
                found.get(448) != analysis.get("entry")):
            continue
        candidates.append((candidate, found))
    for candidate, callbacks in candidates:
        for vector in _ZYDIS_PROFILE_DATA["vectors"]:
            if len(result["cases"]) >= max_cases:
                result["truncated"] = True
                break
            blocks = [
                {"name": "formatter", "size": 584, "image_address": candidate["source_ea"],
                 "pointers": [{"offset": offset, "target_ea": target} for offset, target in callbacks.items()]},
                {"name": "format_buffer", "size": 80, "hex": _ZYDIS_PROFILE_DATA["buffer_template_hex"],
                 "writes": [{"offset": 48, "type": "u64", "value": 512}],
                 "pointers": [{"offset": 72, "target": "formatted_text"}]},
                {"name": "format_context", "size": 40,
                 "writes": [{"offset": 24, "type": "u64", "value": (1 << 64) - 1}],
                 "pointers": [{"offset": 0, "target": "decoded_instruction"},
                              {"offset": 8, "target": "decoded_operands"}]},
                {"name": "decoded_instruction", "size": 360, "hex": vector["instruction_hex"],
                 "readonly": True, "pointers": []},
                {"name": "decoded_operands", "size": 1040, "hex": vector["operands_hex"], "readonly": True},
                {"name": "formatted_text", "size": 512},
            ]
            for kind in ("cpu", "fpu"):
                content = vector.get(f"{kind}_flags_hex")
                if content:
                    name = f"decoded_{kind}_flags"
                    blocks.append({"name": name, "size": len(content) 
                    blocks[3]["pointers"].append({"offset": _ZYDIS_PROFILE_DATA[f"{kind}_flags_offset"], "target": name})
            provenance = [
                {"index": 1, "source": "complete validated IDB ATT preset; original callback addresses",
                 "source_ea": candidate["source_ea"], "profile_id": ZYDIS_ATT_PROFILE_ID,
                 "layout_match": candidate.get("version_match", "layout-and-preset fingerprint; exact binary version unproven"),
                 "evidence": copy.deepcopy(candidate["evidence"])},
                {"index": 2, "source": "pinned library fixed-capacity formatter buffer initialization", "output_block": "formatted_text"},
                {"index": 3, "source": "synthetic context pointing to actual pinned-decoder output",
                 "profile_commit": ZYDIS_PROFILE_COMMIT, "zycore_commit": ZYCORE_PROFILE_COMMIT,
                 "instruction_bytes": vector["code_hex"], "fixture_name": vector["name"],
                 "expected_output": vector["output"], "expected_status": vector["format_status"]},
            ]
            result["cases"].append({
                "id": f"case_{len(result['cases']) + 1:03d}",
                "label": f"Pinned Zydis pre-union ATT profile: {vector['name']} ({vector['code_hex']})",
                "plan": {"blocks": blocks, "args": [{"ref": "formatter"}, {"ref": "format_buffer"}, {"ref": "format_context"}]},
                "provenance": provenance, "profile_id": ZYDIS_ATT_PROFILE_ID,
                "expected": {"output_block": "formatted_text", "text": vector["output"], "status_u32": vector["format_status"]},
            })
        if result["truncated"]:
            break
    if result["cases"]:
        result["notes"] = [
            "Uses real callback addresses from a complete matching IDB preset; code executes in Unicorn",
            "Decoded instruction and operands were generated by the pinned Zydis decoder, not hand-guessed enum values",
            "Pre-union x64 layout matches the selected function; exact binary source revision remains unproven",
            "Compare each concrete result with its recorded expected output before relying on profile compatibility",
            "This bounded fixture suite does not establish full instruction-set or path coverage",
        ]
        result["recognized_inputs"] = {"library_profile": ZYDIS_ATT_PROFILE_ID}
        result["candidate_count"] = len(candidates) * len(_ZYDIS_PROFILE_DATA["vectors"])
        result["candidate_count_complete"] = True
    return result

_ZYDIS_PROFILE_DATA = json.loads(r'''
{
  "decoder_init": 1048576,
  "formatter_init": 1048576,
  "decoder_size": 20,
  "machine_mode_long64": 0,
  "stack_width64": 2,
  "style_att": 0,
  "instruction_size": 360,
  "operand_size": 104,
  "formatter_pointer_slots": [
    80,
    96,
    136,
    144,
    168,
    184,
    224,
    232,
    256,
    272,
    312,
    320,
    344,
    360,
    400,
    408
  ],
  "formatter_scalar_hex": "0000000000000100000000000100000001000000ffffffff020000000100000001000000020000000100000000000000020000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000010000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000001000000000000000100000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000030000000000000003000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000010000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000",
  "number_format_offset": 80,
  "number_format_row_size": 88,
  "cpu_flags_offset": 40,
  "fpu_flags_offset": 48,
  "buffer_template_hex": "0000000000000000000000000000000001000000000000000000000000000000010000000000000001000000000000000002000000000000010000000000000000000000000000000000000000000000",
  "vectors": [
    {
      "name": "nop",
      "decode_status": 1048576,
      "format_status": 1048576,
      "code_hex": "90",
      "output": "nop",
      "operand_count": 0,
      "operand_count_visible": 0,
      "cpu_flags_hex": null,
      "fpu_flags_hex": null,
      "instruction_hex": "00000000e30100000100000000000000000000009040204000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003c000000680000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      "operands_hex": "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    },
    {
      "name": "mov_register",
      "decode_status": 1048576,
      "format_status": 1048576,
      "code_hex": "4889d8",
      "output": "mov %rbx, %rax",
      "operand_count": 2,
      "operand_count_visible": 2,
      "cpu_flags_hex": null,
      "fpu_flags_hex": null,
      "instruction_hex": "00000000b00100000300000000000000000000008940404002020000000000000500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001f000000680000001000000000000000000000000100000001000000480000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000030300020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      "operands_hex": "0000000001000000010000000200000002000000400000000300000040000100000000003500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000100000001000000010000000100000040000000030000004000010000000000380000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    },
    {
      "name": "mov_memory",
      "decode_status": 1048576,
      "format_status": 1048576,
      "code_hex": "488b4310",
      "output": "mov 0x10(%rbx), %rax",
      "operand_count": 2,
      "operand_count_visible": 2,
      "cpu_flags_hex": null,
      "fpu_flags_hex": null,
      "instruction_hex": "00000000b00100000400000000000000000000008b40404002020000000000000500000400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001f000000680000001000000000000000000000000100000001000000480000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010003020000000010000000000000000803000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      "operands_hex": "00000000010000000100000002000000010000004000000003000000400001000000000035000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000002000000010000000100000002000000400000000300000040000100000000000000000001000000c9000000380000000000000000000000000000000100000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    },
    {
      "name": "mov_immediate",
      "decode_status": 1048576,
      "format_status": 1048576,
      "code_hex": "48c7c02a000000",
      "output": "mov $0x2A, %rax",
      "operand_count": 2,
      "operand_count_visible": 2,
      "cpu_flags_hex": null,
      "fpu_flags_hex": null,
      "instruction_hex": "00000000b0010000070000000000000000000000c740404002020000000000000500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001f00000068000000100000000000000000000000010000000100000048000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003000002000000000000000000000000000000000000000001000000000000002a000000000000002003000000000000000000000000000000000000000000000000000000000000",
      "operands_hex": "0000000001000000010000000200000002000000400000000300000040000100000000003500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000400000001000000010000001b000000200000000300000020000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000002a0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    },
    {
      "name": "evex_masked_add",
      "decode_status": 1048576,
      "format_status": 1048576,
      "code_hex": "62f17cc958c1",
      "output": "vaddps %zmm1, %zmm0, %zmm0 {%k1} {z}",
      "operand_count": 4,
      "operand_count_visible": 4,
      "cpu_flags_hex": null,
      "fpu_flags_hex": null,
      "instruction_hex": "00000000310300000600000004000000010000005840204004040000000000002100000000000000000000000000000000000000000000000002000003000000f9000000000000000000000000000000000000000000000000000000080000001e0000000c0000000000000013000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000101010101000f000101000001010000000000000000000000000000030001050000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      "operands_hex": "0000000001000000010000000200000001000000000200000500000020001000000000009800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000100000001000000010000000600000040000000030000000100400000000000f90000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000010000000100000001000000040000000002000005000000200010000000000098000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000001000000010000000100000002000000000200000500000020001000000000009900000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    }
  ]
}
''')

ZYDIS_THIRD_PARTY_NOTICES = 'Embedded profile data and native test fixture provenance\n\nThe MIT License (MIT)\n\nCopyright (c) 2014-2021 Florian Bernd\nCopyright (c) 2014-2021 Joel Höner\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof this software and associated documentation files (the "Software"), to deal\nin the Software without restriction, including without limitation the rights\nto use, copy, modify, merge, publish, distribute, sublicense, and/or sell\ncopies of the Software, and to permit persons to whom the Software is\nfurnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all\ncopies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\nIMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\nFITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\nAUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\nLIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\nOUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\nSOFTWARE.\n\n\n\nThe MIT License (MIT)\n\nCopyright (c) 2018-2020 Florian Bernd\nCopyright (c) 2018-2020 Joel Höner\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof this software and associated documentation files (the "Software"), to deal\nin the Software without restriction, including without limitation the rights\nto use, copy, modify, merge, publish, distribute, sublicense, and/or sell\ncopies of the Software, and to permit persons to whom the Software is\nfurnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all\ncopies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\nIMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\nFITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\nAUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\nLIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\nOUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\nSOFTWARE.\n\n'

"""Bounded, deterministic input plans for concrete function emulation."""

import copy
import itertools
import json
import math

PLANNER_MAX_BUFFER = 65536
PLANNER_MAX_ARGUMENTS = 16
PLANNER_MAX_CASES = 128
PLANNER_GRAPH_MAX_DEPTH = 3
PLANNER_GRAPH_MAX_BLOCKS = 16
PLANNER_GRAPH_MAX_MEMORY = 1048576

def _plan_int(value):
    return isinstance(value, int) and not isinstance(value, bool)

def _plan_unique(values):
    result = []
    seen = set()
    for value in values:
        key = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if key not in seen:
            seen.add(key)
            result.append(value)
    return result

def _plan_width(parameter):
    width = parameter.get("size_bytes", 8)
    return width if _plan_int(width) and width in (1, 2, 4, 8) else None

def _plan_integer(value, width, signed=None):
    if not _plan_int(value) or width not in (1, 2, 4, 8):
        return None
    bits = width * 8
    mask = (1 << bits) - 1
    if value < -(1 << (bits - 1)) or value > mask:
        return None
    encoded = value & mask
    if signed is True and encoded & (1 << (bits - 1)):
        return encoded - (1 << bits)
    if signed is False:
        return encoded
    return value

def _plan_mask_candidates(hints, width):
    limit = (1 << (8 * width)) - 1
    values = []
    combined = 0
    fixed = 0
    compatible = True
    has_constraints = False
    for hint in hints:
        mask = hint.get("mask")
        if mask is None and hint.get("kind") == "mask":
            mask = hint.get("value")
        if not _plan_int(mask) or not 0 < mask <= limit:
            continue
        low_bit = mask & -mask
        values.extend((mask, low_bit))
        expected = hint.get("expected")
        if expected is None and hint.get("kind") != "mask":
            expected = hint.get("value")
        if not _plan_int(expected) or expected < 0 or expected & ~mask:
            continue
        op = str(hint.get("operator", "eq")).lower()
        if op in ("eq", "==", "cot_eq"):
            desired = expected
            values.extend((expected, expected ^ low_bit))
        elif op in ("ne", "!=", "cot_ne"):
            desired = low_bit if expected == 0 else 0
            values.extend((desired, expected))
        else:
            continue
        has_constraints = True
        if (combined ^ desired) & (fixed & mask):
            compatible = False
        combined = (combined & ~mask) | desired
        fixed |= mask
    if compatible and has_constraints:
        values.insert(0, combined)
    return _plan_unique(values)

def _plan_hinted_values(hints, width, signed=None):
    exact = []
    boundaries = []
    exact.extend(value for raw in _plan_mask_candidates(hints, width)
                 if (value := _plan_integer(raw, width, signed)) is not None)
    for hint in hints:
        if hint.get("kind") == "mask":
            continue
        raw = hint.get("value")
        if not _plan_int(raw):
            continue
        value = _plan_integer(raw, width, signed)
        if value is not None:
            exact.append(value)
        for neighbor in (raw - 1, raw + 1):
            value = _plan_integer(neighbor, width, signed)
            if value is not None:
                boundaries.append(value)
    return _plan_unique(exact), _plan_unique(boundaries)

def _plan_parameter_values(parameter, hints):
    kind = parameter["kind"]
    if kind in ("f32", "f64"):
        return [0.0, 1.0, -1.0, 0.5, 2.0], [], kind
    width = _plan_width(parameter)
    signed = parameter.get("signed")
    exact, boundaries = _plan_hinted_values(hints, width, signed)
    enum_values = []
    for item in parameter.get("enum_values", []):
        raw = item.get("value") if isinstance(item, dict) else item
        value = _plan_integer(raw, width, signed)
        if value is not None:
            enum_values.append(value)

    core = _plan_unique(enum_values + exact + list(range(10)))
    mask = (1 << (width * 8)) - 1
    extremes = [-1, 10, (1 << (width * 8 - 1)) - 1, -(1 << (width * 8 - 1)), mask]
    for raw in extremes:
        value = _plan_integer(raw, width, signed)
        if value is not None:
            boundaries.append(value)
    return core[:32], _plan_unique(boundaries), "int"

def _plan_accesses(analysis, index):
    accesses = [item for item in analysis.get("accesses", []) + analysis.get("pointer_chains", [])
                if isinstance(item, dict) and item.get("index") == index]
    accesses.extend(dict(item, size=8) for item in _plan_callback_slots(analysis, index))
    return accesses

def _plan_callback_slots(analysis, index=None):
    """Callback slots are code pointers, never candidate data-buffer links."""
    slots = []
    for item in analysis.get("callback_slots", [])[:128]:
        if not isinstance(item, dict) or not _plan_int(item.get("index")):
            continue
        path, offset = item.get("path", []), item.get("offset")
        if (index is not None and item["index"] != index or
                not isinstance(path, list) or len(path) > PLANNER_GRAPH_MAX_DEPTH or
                any(not _plan_int(part) or not 0 <= part <= PLANNER_MAX_BUFFER - 8 for part in path) or
                not _plan_int(offset) or not 0 <= offset <= PLANNER_MAX_BUFFER - 8):
            continue
        slots.append(dict(item, path=list(path)))
    return slots

def _plan_pointer_fields(analysis, index):
    fields = set()
    for item in _plan_accesses(analysis, index):
        path = item.get("path")
        if isinstance(path, list) and path and _plan_int(path[0]):
            fields.add(path[0])
        if item.get("pointer") or item.get("nested") or item.get("kind") in ("pointer", "nested_pointer"):
            if _plan_int(item.get("offset")):
                fields.add(item["offset"])
    for item in analysis.get("pointer_fields", []):
        if isinstance(item, dict) and item.get("index") == index and _plan_int(item.get("offset")):
            fields.add(item["offset"])
    for item in _plan_callback_slots(analysis, index):
        fields.add(item["path"][0] if item["path"] else item["offset"])
    return fields

def _plan_buffer(parameter, accesses):
    index = parameter["index"]
    minimum = 0
    maximum = 1
    unknown_extent = False
    pointee = parameter.get("pointee_size")
    if _plan_int(pointee) and pointee > 0:
        maximum = pointee
    for item in accesses:
        path = item.get("path")
        if isinstance(path, list) and path:
            offset, size = path[0], 8
        else:
            offset, size = item.get("offset"), item.get("size")
        if not _plan_int(offset) or not _plan_int(size) or size <= 0:
            unknown_extent = True
            continue
        minimum = min(minimum, offset)
        maximum = max(maximum, offset + size)
    prefix = ((-minimum + 15) 
    required = prefix + maximum
    if required > PLANNER_MAX_BUFFER or required <= 0:
        return None, None, f"Argument {index} needs more than {PLANNER_MAX_BUFFER} synthetic bytes"
    size = ((max(required, 4096 if unknown_extent else 256) + 255) 
    if size > PLANNER_MAX_BUFFER:
        return None, None, f"Argument {index} has an extent outside the bounded buffer model"
    block = {"name": f"arg{index}", "size": size, "writes": [], "pointers": []}
    reference = {"ref": block["name"]}
    if prefix:
        reference["offset"] = prefix
    return block, reference, None

def _plan_field_dimensions(analysis, parameters, blocks_by_argument):
    grouped = {}
    notes = []
    for hint in analysis.get("hints", []):
        if not isinstance(hint, dict):
            continue
        index, offset, width = hint.get("index"), hint.get("offset"), hint.get("size")
        if hint.get("path"):
            notes.append(f"Argument {index} has a nested-field condition; its pointee needs an explicit plan")
            continue
        if index not in blocks_by_argument or not _plan_int(offset):
            continue
        if not _plan_int(width) or width not in (1, 2, 4, 8):
            continue
        if (any(offset < field + 8 and field < offset + width
                for field in _plan_pointer_fields(analysis, index)) or hint.get("pointer")):
            notes.append(f"Argument {index} field {offset:+#x} is a pointer; scalar mutation skipped")
            continue
        block, reference = blocks_by_argument[index]
        block_offset = reference.get("offset", 0) + offset
        if block_offset < 0 or block_offset + width > block["size"]:
            notes.append(f"Argument {index} field {offset:+#x} is outside its generated block")
            continue
        grouped.setdefault((index, offset, width), []).append(hint)
    dimensions = []
    for (index, offset, width), hints in sorted(grouped.items()):
        core, boundaries = _plan_hinted_values(hints, width, False)
        if any(h.get("kind") == "compare" and h.get("value") == 0 for h in hints):
            core.extend((0, 1))
        core = _plan_unique(core)
        core = [value & ((1 << (8 * width)) - 1) for value in core]
        boundaries = [value & ((1 << (8 * width)) - 1) for value in boundaries]
        block, reference = blocks_by_argument[index]
        dimensions.append({"kind": "field", "index": index, "offset": offset,
                           "block": block["name"], "block_offset": reference.get("offset", 0) + offset,
                           "width": width, "core": core[:16], "boundaries": _plan_unique(boundaries),
                           "source": "synthetic field values from branch hints"})
    return dimensions, _plan_unique(notes)

def _plan_apply(plan, provenance, dimension, value):
    index = dimension["index"]
    if dimension["kind"] == "field":
        block = next(b for b in plan["blocks"] if b["name"] == dimension["block"])
        encoded = value & ((1 << (dimension["width"] * 8)) - 1)
        write = {"offset": dimension["block_offset"], "type": f"u{dimension['width'] * 8}", "value": encoded}
        block["writes"] = [w for w in block["writes"] if w["offset"] != write["offset"]]
        block["writes"].append(write)
        provenance[index - 1].setdefault("field_inputs", []).append({
            "offset": dimension["offset"], "width": dimension["width"],
            "value": encoded, "source": dimension["source"]})
        return f"arg{index}[{dimension['offset']:+#x}]={encoded:#x}"
    if dimension["kind"] in ("f32", "f64"):
        plan["args"][index - 1] = {dimension["kind"]: float(value)}
    else:
        plan["args"][index - 1] = value
    provenance[index - 1]["value"] = copy.deepcopy(plan["args"][index - 1])
    provenance[index - 1]["source"] = dimension["source"]
    return f"arg{index}={value}"

def _plan_overlap(left, right):
    if left["index"] != right["index"]:
        return False
    if left["kind"] != "field" or right["kind"] != "field":
        return True
    return (left["offset"] < right["offset"] + right["width"] and
            right["offset"] < left["offset"] + left["width"])

def _plan_write_width(write):
    name = str(write.get("type", ""))
    if name[:1] in ("u", "i", "f") and name[1:].isdigit():
        bits = int(name[1:])
        if bits in (8, 16, 32, 64):
            return bits 
    return None

def _plan_grow_block(block, minimum):
    required = max(block["size"], ((max(minimum, 256) + 255) 
    if required > PLANNER_MAX_BUFFER:
        raise ValueError(f"required object extent exceeds {PLANNER_MAX_BUFFER} bytes")
    block["size"] = required

def _plan_add_link(block, offset, target, target_offset=0):
    for write in block.get("writes", []):
        width = _plan_write_width(write)
        if width is None:
            raise ValueError("an existing write has an unknown width")
        if offset < write["offset"] + width and write["offset"] < offset + 8:
            raise ValueError("a pointer field overlaps an initialized scalar field")
    initializer = block.get("hex", "")
    if initializer:
        try:
            initial_bytes = bytes.fromhex(initializer)
        except (ValueError, TypeError):
            raise ValueError("an existing block has an invalid byte initializer")
        if any(initial_bytes[offset:offset + 8]):
            raise ValueError("a pointer field already has nonzero byte initialization")
    for link in block.get("pointers", []):
        if link["offset"] == offset:
            if link.get("target") == target and link.get("target_offset", 0) == target_offset:
                return
            raise ValueError("two inferred links conflict at the same pointer field")
        if offset < link["offset"] + 8 and link["offset"] < offset + 8:
            raise ValueError("inferred pointer fields overlap")
    _plan_grow_block(block, offset + 8)
    pointer = {"offset": offset, "target": target}
    if target_offset:
        pointer["target_offset"] = target_offset
    block.setdefault("pointers", []).append(pointer)

def build_graph_case(analysis, basecase):
    """Offer a separate, bounded graph hypothesis for statically seen loads.

    A shared path prefix shares one generated child. Different pointer fields and
    argument roots stay separate; actual heap aliasing and invariants are unknown.
    """
    output = {"case": None, "notes": [], "skipped_chains": []}
    chains = list(analysis.get("pointer_chains", []))
    chains.extend(item for item in analysis.get("accesses", [])
                  if isinstance(item, dict) and item.get("path"))
    if not chains:
        return output
    if not isinstance(basecase, dict) or not isinstance(basecase.get("plan"), dict):
        raise ValueError("basecase must contain a concrete plan")
    plan = copy.deepcopy(basecase["plan"])
    if not isinstance(plan.get("blocks"), list) or not isinstance(plan.get("args"), list):
        raise ValueError("basecase plan must contain blocks and args arrays")
    nodes = {}
    accepted = []
    seen = set()
    callback_slots = _plan_callback_slots(analysis)
    for chain in chains[:128]:
        if not isinstance(chain, dict):
            output["skipped_chains"].append({"reason": "invalid pointer-chain record"})
            continue
        index, path = chain.get("index"), chain.get("path")
        offset, size = chain.get("offset"), chain.get("size")
        try:
            if not _plan_int(index) or not 1 <= index <= len(plan["args"]):
                raise ValueError("argument index is unavailable")
            if not isinstance(path, list) or not 1 <= len(path) <= PLANNER_GRAPH_MAX_DEPTH:
                raise ValueError("pointer path is empty or exceeds three links")
            if any(not _plan_int(part) or part < 0 for part in path):
                raise ValueError("unknown or negative pointer-field offset")
            if not _plan_int(offset) or offset < 0 or not _plan_int(size) or size <= 0:
                raise ValueError("terminal extent is unknown or negative")
            if any(part + 8 > PLANNER_MAX_BUFFER for part in path) or offset + size > PLANNER_MAX_BUFFER:
                raise ValueError("a link or terminal extent exceeds the per-object limit")
            for depth, part in enumerate(path):
                if any(slot["index"] == index and slot["path"] == path[:depth] and
                       part < slot["offset"] + 8 and slot["offset"] < part + 8
                       for slot in callback_slots):
                    raise ValueError("observed callback field needs a verified code target, not a data buffer")
            key = index, tuple(path), offset, size
            if key in seen:
                continue
            seen.add(key)
            reference = plan["args"][index - 1]
            if not isinstance(reference, dict) or not isinstance(reference.get("ref"), str):
                raise ValueError("argument is not a named buffer reference")
            root_offset = reference.get("offset", 0)
            if not _plan_int(root_offset) or root_offset < 0:
                raise ValueError("root buffer reference offset is invalid")
            trial = copy.deepcopy(plan)
            trial_nodes = dict(nodes)
            blocks = {block["name"]: block for block in trial["blocks"]}
            if reference["ref"] not in blocks:
                raise ValueError("root buffer is unavailable")
            parent = blocks[reference["ref"]]
            for depth, part in enumerate(path):
                prefix = tuple(path[:depth + 1])
                node_key = index, prefix
                child_name = trial_nodes.get(node_key)
                if child_name is None:
                    if len(trial_nodes) >= PLANNER_GRAPH_MAX_BLOCKS:
                        raise ValueError("more than sixteen additional objects are required")
                    child_name = f"arg{index}" + "".join(f"_p{component:x}" for component in prefix)
                    if child_name in blocks:
                        raise ValueError("generated child name conflicts with an existing object")
                    child = {"name": child_name, "size": 256, "writes": [], "pointers": []}
                    blocks[child_name] = child
                    trial["blocks"].append(child)
                    trial_nodes[node_key] = child_name
                effective_offset = part + (root_offset if depth == 0 else 0)
                _plan_add_link(parent, effective_offset, child_name)
                parent = blocks[child_name]
            _plan_grow_block(parent, offset + size)
            total = sum(block["size"] for block in trial["blocks"])
            if total > PLANNER_GRAPH_MAX_MEMORY:
                raise ValueError("graph memory would exceed one MiB")
            plan, nodes = trial, trial_nodes
            accepted.append({"index": index, "path": list(path), "offset": offset, "size": size})
        except (ValueError, TypeError, KeyError) as exc:
            output["skipped_chains"].append({"index": index, "path": copy.deepcopy(path),
                                              "offset": offset, "size": size, "reason": str(exc)})
    if len(chains) > 128:
        output["notes"].append("Pointer graph inference examined only the first 128 chains")
    if not accepted:
        output["notes"].append("No bounded synthetic pointer graph could be built from the observed chains")
        return output
    provenance = copy.deepcopy(basecase.get("provenance", []))
    for item in provenance:
        relevant = [chain for chain in accepted if chain["index"] == item.get("index")]
        if relevant:
            item["source"] = "synthetic pointer graph; required object invariants unverified"
            item["pointer_chains"] = relevant
            item["aliasing"] = "identical observed prefixes share; other generated objects remain separate"
    output["case"] = {"id": "synthetic_graph", "label": "Synthetic pointer graph; object invariants unverified",
                      "plan": plan, "provenance": provenance, "synthetic_graph": True,
                      "accepted_chains": accepted}
    output["notes"].append(f"Separate synthetic graph case connects {len(accepted)} observed chains using {len(nodes)} new objects")
    output["notes"].append("Validating required object invariants still needs caller state; generated objects are zero-filled hypotheses")
    output["notes"].append("Graph construction does not infer actual heap aliases, OS contexts, object constructors, or function pointers")
    if output["skipped_chains"]:
        output["notes"].append(f"Synthetic graph omitted {len(output['skipped_chains'])} chains outside its structural limits")
    return output

def _plan_valid_evidence(item):
    evidence = item.get("evidence")
    return (item.get("confidence") == "strong_pattern" and isinstance(evidence, list) and
            len({entry.strip() for entry in evidence if isinstance(entry, str) and entry.strip()}) >= 2)

def _plan_correlated_inputs(analysis, parameters):
    accepted_ranges, accepted_objects, rejected = [], [], []
    invalid_range_indices, invalid_object_indices = set(), set()
    count = len(parameters)

    def pointer_argument(index):
        return (_plan_int(index) and 1 <= index <= count and
                parameters[index - 1].get("kind") in ("pointer", "int") and
                _plan_width(parameters[index - 1]) == 8 and
                not parameters[index - 1].get("function_pointer"))

    for item in analysis.get("relationships", [])[:64]:
        if not isinstance(item, dict) or item.get("kind") != "pointer_range":
            continue
        begin, end, width = item.get("begin_index"), item.get("end_index"), item.get("element_size")
        reason = None
        if not _plan_valid_evidence(item):
            reason = "range lacks a strong pattern with independent evidence"
        elif not pointer_argument(begin) or not pointer_argument(end) or begin == end:
            reason = "range needs two distinct pointer-compatible arguments"
        elif not _plan_int(width) or width not in (1, 2, 4, 8):
            reason = "range element width is unsupported"
        if reason:
            rejected.append({"kind": "pointer_range", "begin_index": begin, "end_index": end, "reason": reason})
            if _plan_valid_evidence(item):
                invalid_range_indices.update(i for i in (begin, end) if _plan_int(i))
            continue
        value = {"kind": "pointer_range", "begin_index": begin, "end_index": end,
                 "element_size": width, "confidence": "strong_pattern", "evidence": copy.deepcopy(item["evidence"])}
        if not any(all(old[key] == value[key] for key in ("begin_index", "end_index", "element_size"))
                   for old in accepted_ranges):
            accepted_ranges.append(value)
    for item in analysis.get("object_hints", [])[:32]:
        if not isinstance(item, dict) or item.get("kind") != "msvc_basic_string":
            continue
        index, width = item.get("index"), item.get("char_width")
        reason = None
        if not _plan_valid_evidence(item):
            reason = "string object lacks a strong pattern with independent evidence"
        elif not pointer_argument(index):
            reason = "string object needs a pointer-compatible argument"
        elif not _plan_int(width) or width not in (1, 2):
            reason = "only one-byte and two-byte character layouts are supported"
        elif (not all(_plan_int(item.get(key)) for key in ("buffer_offset", "size_offset", "capacity_offset", "inline_capacity")) or
              (item.get("buffer_offset"), item.get("size_offset"), item.get("capacity_offset"), item.get("inline_capacity")) != (0, 16, 24, 16 
            reason = "string layout does not match the observed x64 MSVC value layout"
        elif item.get("heap_allocator", "malloc") not in ("malloc", "operator_new", "operator_new_array"):
            reason = "string heap allocator family is unsupported"
        if reason:
            rejected.append({"kind": "msvc_basic_string", "index": index, "reason": reason})
            if _plan_int(index) and _plan_valid_evidence(item):
                invalid_object_indices.add(index)
            continue
        value = {"kind": "msvc_basic_string", "index": index, "char_width": width,
                 "buffer_offset": 0, "size_offset": 16, "capacity_offset": 24,
                 "inline_capacity": 16 
                 "evidence": copy.deepcopy(item["evidence"]),
                 "heap_allocator": item.get("heap_allocator", "malloc"),
                 "allocator_evidenced": "heap_allocator" in item}
        old = next((old for old in accepted_objects if old["index"] == index), None)
        if old is not None and (old["char_width"], old["heap_allocator"]) != (width, value["heap_allocator"]):
            invalid_object_indices.add(index)
            rejected.append({"kind": "msvc_basic_string", "index": index, "reason": "contradictory layouts or allocator families"})
        elif old is None:
            accepted_objects.append(value)
    for left, right in itertools.combinations(accepted_ranges, 2):
        lset = {left["begin_index"], left["end_index"]}
        rset = {right["begin_index"], right["end_index"]}
        if lset & rset:
            invalid_range_indices.update(lset | rset)
            rejected.append({"kind": "pointer_range", "reason": "overlapping range hints cannot be initialized independently"})
    for obj in accepted_objects:
        for item in accepted_ranges:
            if obj["index"] in (item["begin_index"], item["end_index"]):
                invalid_object_indices.add(obj["index"])
                invalid_range_indices.update((item["begin_index"], item["end_index"]))
                rejected.append({"kind": "correlated_inputs", "index": obj["index"], "reason": "one argument was identified as both object and range endpoint"})
    accepted_ranges = [item for item in accepted_ranges if not {item["begin_index"], item["end_index"]} & invalid_range_indices]
    accepted_objects = [item for item in accepted_objects if item["index"] not in invalid_object_indices]
    return {"ranges": accepted_ranges, "objects": accepted_objects, "rejected": rejected}

def _plan_case_copy(basecase):
    if not isinstance(basecase, dict) or not isinstance(basecase.get("plan"), dict):
        raise ValueError("basecase must contain a concrete plan")
    result = copy.deepcopy(basecase)
    plan = result["plan"]
    if not isinstance(plan.get("args"), list) or not isinstance(plan.get("blocks"), list):
        raise ValueError("case plan must contain args and blocks arrays")
    provenance = result.setdefault("provenance", [])
    if not isinstance(provenance, list):
        raise ValueError("case provenance must be an array")
    for index in range(1, len(plan["args"]) + 1):
        if not any(item.get("index") == index for item in provenance if isinstance(item, dict)):
            provenance.append({"index": index, "source": "explicit case input", "value": copy.deepcopy(plan["args"][index - 1])})
    provenance.sort(key=lambda item: item["index"])
    return result

def _plan_case_index(case, index):
    if not _plan_int(index) or not 1 <= index <= len(case["plan"]["args"]):
        raise ValueError("argument index is outside the case")

def _plan_identifier(name):
    if (not isinstance(name, str) or not name or len(name) > 63 or
            not (name[0].isalpha() and name[0].isascii() or name[0] == "_") or
            any(not (char.isascii() and char.isalnum() or char == "_") for char in name)):
        raise ValueError("block name must be an ASCII identifier of at most 63 characters")
    return name

def _plan_prune_replaced_blocks(plan, candidates):
    referenced = {arg.get("ref") for arg in plan["args"] if isinstance(arg, dict) and "ref" in arg}
    referenced.update(arg["ref"] for phase in plan.get("initializers", []) if isinstance(phase, dict)
                      for arg in phase.get("args", []) if isinstance(arg, dict) and "ref" in arg)
    referenced.update(pointer.get("target") for block in plan["blocks"] if block["name"] not in candidates
                      for pointer in block.get("pointers", []))

    pending = list(referenced & candidates)
    by_name = {block["name"]: block for block in plan["blocks"]}
    while pending:
        name = pending.pop()
        for pointer in by_name.get(name, {}).get("pointers", []):
            target = pointer.get("target")
            if target not in referenced:
                referenced.add(target)
                if target in candidates:
                    pending.append(target)
    plan["blocks"] = [block for block in plan["blocks"] if block["name"] not in candidates or block["name"] in referenced]

def make_pointer_range_case(basecase, begin_index, end_index, data=b"", element_size=1, name=None):
    """Set a half-open range using two references into the same allocation."""
    result = _plan_case_copy(basecase)
    _plan_case_index(result, begin_index)
    _plan_case_index(result, end_index)
    if begin_index == end_index:
        raise ValueError("range endpoints must be different arguments")
    if not _plan_int(element_size) or element_size not in (1, 2, 4, 8):
        raise ValueError("element_size must be 1, 2, 4 or 8")
    if not isinstance(data, (bytes, bytearray)) or len(data) % element_size:
        raise ValueError("range data must contain whole elements")
    data = bytes(data)
    if len(data) + element_size > PLANNER_MAX_BUFFER:
        raise ValueError("range data exceeds the bounded allocation limit")
    name = _plan_identifier(name or f"range{begin_index}_{end_index}")
    plan = result["plan"]
    old = {plan["args"][i - 1].get("ref") for i in (begin_index, end_index)
           if isinstance(plan["args"][i - 1], dict)}
    existing = next((block for block in plan["blocks"] if block["name"] == name), None)
    if existing is not None and name not in old:
        raise ValueError("range block name conflicts with another object")
    plan["blocks"] = [block for block in plan["blocks"] if block["name"] != name]
    plan["blocks"].append({"name": name, "size": len(data) + element_size,
                           "hex": (data + bytes(element_size)).hex(), "writes": [], "pointers": []})
    plan["args"][begin_index - 1] = {"ref": name}
    plan["args"][end_index - 1] = {"ref": name, "offset": len(data)}
    _plan_prune_replaced_blocks(plan, old - {name, None})
    for index, role in ((begin_index, "begin"), (end_index, "end")):
        item = next(item for item in result["provenance"] if item["index"] == index)
        item.update(source="synthetic related pointer range", value=copy.deepcopy(plan["args"][index - 1]),
                    size=len(data) + element_size, range_input={"role": role, "begin_index": begin_index, "end_index": end_index,
                                 "element_size": element_size, "elements": len(data) 
                                 "byte_length": len(data), "block": name})
    result["label"] = f"Synthetic range args {begin_index}/{end_index}: {len(data) // element_size} elements"
    return result

def _plan_block_initializer(block):
    if "image_address" in block:
        raise ValueError("a copied IDB object cannot be overwritten by a synthetic object helper")
    if "hex" in block:
        value = bytes.fromhex(block["hex"])
    elif "text" in block:
        encoding = block.get("encoding", "utf-8")
        if encoding not in ("ascii", "utf-8", "utf-16le"):
            raise ValueError("existing object encoding is unsupported")
        value = block["text"].encode(encoding) + (b"\0\0" if encoding == "utf-16le" else b"\0")
    else:
        value = b""
    if len(value) > block["size"]:
        raise ValueError("existing object initializer exceeds its allocation")
    return bytearray(value.ljust(block["size"], b"\0"))

def make_image_object_case(basecase, object_index, source_ea, size, callback_bindings=()):
    """Copy one complete IDB object and retain its verified callback addresses.

    This does not reconstruct the object's pointees or the other arguments. Raw
    pointers in the source remain image addresses, as in a native shallow copy.
    Each callback binding must refer to this same source object and be verified
    by the IDA adapter; independent candidate objects are never merged.
    """
    result = _plan_case_copy(basecase)
    _plan_case_index(result, object_index)
    if not _plan_int(source_ea) or not 0 < source_ea < 1 << 64:
        raise ValueError("source_ea must be a nonzero image address")
    if not _plan_int(size) or not 1 <= size <= PLANNER_MAX_BUFFER or source_ea + size > 1 << 64:
        raise ValueError("image object extent is outside the bounded address space")
    if not isinstance(callback_bindings, (list, tuple)) or len(callback_bindings) > 128:
        raise ValueError("callback bindings must be a bounded sequence")
    pointers = []
    claimed = set()
    for binding in callback_bindings:
        if not isinstance(binding, dict):
            raise ValueError("callback binding must be an object")
        path, offset, target = binding.get("path", []), binding.get("offset"), binding.get("target_ea")
        identity = binding.get("target_identity")
        if (not _plan_int(binding.get("index")) or binding["index"] != object_index or
                binding.get("source_object") != source_ea or
                binding.get("target_verified") is not True or
                not isinstance(identity, dict) or identity.get("kind") not in ("local_function", "import") or
                not _plan_int(target) or not 0 < target < 1 << 64 or
                not isinstance(binding.get("evidence"), list) or not binding["evidence"]):
            raise ValueError("callback binding lacks a verified target tied to this source object")
        if (not isinstance(path, list) or len(path) > PLANNER_GRAPH_MAX_DEPTH or
                any(not _plan_int(part) or not 0 <= part <= PLANNER_MAX_BUFFER - 8 for part in path)):
            raise ValueError("callback binding has an invalid pointer path")
        if not _plan_int(offset) or not 0 <= offset <= PLANNER_MAX_BUFFER - 8:
            raise ValueError("callback binding has an invalid field offset")
        if path:

            continue
        if offset + 8 > size:
            raise ValueError("callback field lies outside the copied object")
        occupied = set(range(offset, offset + 8))
        if claimed & occupied:
            if any(pointer["offset"] == offset and pointer["target_ea"] == target for pointer in pointers):
                continue
            raise ValueError("callback fields overlap")
        claimed.update(occupied)
        pointers.append({"offset": offset, "target_ea": target})
    plan = result["plan"]
    old_ref = plan["args"][object_index - 1]
    old_name = old_ref.get("ref") if isinstance(old_ref, dict) else None
    name = f"arg{object_index}_image"
    if any(block["name"] == name and name != old_name for block in plan["blocks"]):
        raise ValueError("copied object block name conflicts with another object")
    plan["blocks"] = [block for block in plan["blocks"] if block["name"] != name]
    plan["blocks"].append({"name": name, "size": size, "image_address": source_ea,
                           "writes": [], "pointers": pointers})
    plan["args"][object_index - 1] = {"ref": name}
    _plan_prune_replaced_blocks(plan, {old_name} - {name, None})
    item = next(item for item in result["provenance"] if item["index"] == object_index)
    item.update(source="complete static IDB object candidate; runtime validity unverified",
                value={"ref": name}, source_ea=source_ea, size=size,
                callback_bindings=copy.deepcopy(list(callback_bindings)),
                pointer_policy="source pointers preserved; pointee state is not reconstructed")
    result["label"] = f"IDB object at {source_ea:#x} for argument {object_index}; remaining state synthetic"
    return result

def make_msvc_string_case(basecase, object_index, initial="", char_width=2, capacity=None,
                          heap_allocator="malloc"):
    """Initialize an explicitly selected MSVC x64 string value layout.

    Offsets are buffer/pointer 0, size 16, capacity 24. Debug proxy bases and
    custom allocators are not inferred. heap_allocator describes the emulator's
    allocation family for an existing heap buffer, which must match the target.
    Buffers of at least 4096 bytes use the MSVC STL large-allocation convention:
    a 32-byte-aligned payload and its raw allocation pointer stored at payload-8.
    """
    result = _plan_case_copy(basecase)
    _plan_case_index(result, object_index)
    if not _plan_int(char_width) or char_width not in (1, 2):
        raise ValueError("char_width must be 1 or 2")
    if heap_allocator not in ("malloc", "operator_new", "operator_new_array"):
        raise ValueError("unsupported string heap allocator family")
    if isinstance(initial, str):
        content = initial.encode("utf-8" if char_width == 1 else "utf-16le")
    elif isinstance(initial, (bytes, bytearray)):
        content = bytes(initial)
    else:
        raise ValueError("initial string must be text or bytes")
    if len(content) % char_width:
        raise ValueError("initial string has a partial character element")
    length = len(content) 
    inline_capacity = 16 
    if capacity is None:
        capacity = inline_capacity if length <= inline_capacity else length | inline_capacity
    if not _plan_int(capacity) or capacity < max(length, inline_capacity):
        raise ValueError("string capacity must cover its size and the small-string threshold")
    payload_size = (capacity + 1) * char_width
    large_allocation = payload_size >= 4096
    allocation_size = payload_size + (39 if large_allocation else 0)
    if allocation_size > PLANNER_MAX_BUFFER:
        raise ValueError("string capacity exceeds the bounded allocation limit")
    plan = result["plan"]
    reference = plan["args"][object_index - 1]
    if not isinstance(reference, dict) or "ref" not in reference:
        raise ValueError("string object argument must reference a named block")
    block = next((block for block in plan["blocks"] if block["name"] == reference["ref"]), None)
    origin = reference.get("offset", 0)
    if block is None or not _plan_int(origin) or origin < 0 or origin + 32 > block["size"]:
        raise ValueError("string object needs 32 bytes within its referenced block")
    data = _plan_block_initializer(block)
    data[origin:origin + 32] = bytes(32)
    old_children = {pointer["target"] for pointer in block.get("pointers", [])
                    if origin <= pointer["offset"] < origin + 32}
    retained_writes = []
    for write in block.get("writes", []):
        width = _plan_write_width(write)
        if width is None:
            raise ValueError("existing write has an unknown width")
        if write["offset"] < origin + 32 and origin < write["offset"] + width:
            if write["offset"] < origin or write["offset"] + width > origin + 32:
                raise ValueError("existing scalar write straddles the string object boundary")
        else:
            retained_writes.append(write)
    retained_pointers = []
    for link in block.get("pointers", []):
        if link["offset"] < origin + 32 and origin < link["offset"] + 8:
            if link["offset"] < origin or link["offset"] + 8 > origin + 32:
                raise ValueError("existing pointer write straddles the string object boundary")
        else:
            retained_pointers.append(link)
    mode = "inline" if capacity == inline_capacity else "heap"
    if mode == "inline":
        data[origin:origin + len(content)] = content
        data[origin + len(content):origin + len(content) + char_width] = bytes(char_width)
    else:
        child_name = _plan_identifier(block["name"] + "_string_data")
        other = next((b for b in plan["blocks"] if b["name"] == child_name), None)
        if other is not None and child_name not in old_children:
            raise ValueError("string heap block name conflicts with another object")
        plan["blocks"] = [b for b in plan["blocks"] if b["name"] != child_name]
        payload_offset = 32 if large_allocation else 0
        child = {"name": child_name, "size": allocation_size,
                 "hex": (bytes(payload_offset) + content + bytes(char_width)).hex(),
                 "writes": [], "pointers": [], "storage": "heap", "allocator": heap_allocator}
        pointer = {"offset": origin, "target": child_name}
        if large_allocation:
            child["alignment"] = 32
            child["pointers"] = [{"offset": 24, "target": child_name}]
            pointer["target_offset"] = payload_offset
        plan["blocks"].append(child)
        retained_pointers.append(pointer)
        old_children.discard(child_name)
    block.pop("text", None)
    block.pop("encoding", None)
    block["hex"] = bytes(data).hex()
    block["writes"] = retained_writes + [
        {"offset": origin + 16, "type": "u64", "value": length},
        {"offset": origin + 24, "type": "u64", "value": capacity}]
    block["pointers"] = retained_pointers
    _plan_prune_replaced_blocks(plan, old_children)
    item = next(item for item in result["provenance"] if item["index"] == object_index)
    item.update(source="synthetic MSVC basic_string64 object", value=copy.deepcopy(reference),
                object_input={"kind": "msvc_basic_string", "char_width": char_width,
                              "size": length, "capacity": capacity, "mode": mode,
                              "initial_hex": content.hex(), "heap_allocator": heap_allocator if mode == "heap" else None,
                              "large_allocation": mode == "heap" and large_allocation,
                              "payload_offset": 32 if mode == "heap" and large_allocation else 0})
    result["label"] = f"Synthetic MSVC string arg{object_index}: {mode}, size {length}, capacity {capacity}"
    return result

def _plan_range_text(text, width):
    return b"".join(ord(character).to_bytes(width, "little") for character in text)

def _plan_related_cases(basecase, facts):
    ranges, objects = facts["ranges"], facts["objects"]
    if not ranges and not objects:
        return []
    seed = _plan_case_copy(basecase)
    for item in objects:
        seed = make_msvc_string_case(seed, item["index"], char_width=item["char_width"],
                                    heap_allocator=item["heap_allocator"])
    for item in ranges:
        seed = make_pointer_range_case(seed, item["begin_index"], item["end_index"], element_size=item["element_size"])
    seed["label"] = "Recognized input layout: empty initialized objects and valid empty ranges"
    cases = [seed]
    if len(objects) == 1 and len(ranges) == 1:
        obj, relation = objects[0], ranges[0]
        small = obj["inline_capacity"]
        heap_capacity = (small + 1) * 2 - 1
        profiles = [
            ("Short inline object and source range", "A", small, "BC"),
            ("Full inline object and nonempty source; capacity pressure", "A" * small, small, "BC"),
            ("Full existing heap object and nonempty source; capacity pressure", "H" * heap_capacity, heap_capacity, "BC"),
            ("Existing heap object with spare capacity", "H" * (small + 1), heap_capacity, "BC")]
        for label, text, capacity, source in profiles:
            case = make_msvc_string_case(seed, obj["index"], text, obj["char_width"], capacity, obj["heap_allocator"])
            case = make_pointer_range_case(case, relation["begin_index"], relation["end_index"],
                                           _plan_range_text(source, relation["element_size"]), relation["element_size"])
            case["label"] = label + " (synthetic recognized-layout test)"
            cases.append(case)
    else:
        for relation in ranges[:4]:
            for count in (1, 4, 16):
                case = make_pointer_range_case(seed, relation["begin_index"], relation["end_index"],
                                               _plan_range_text("A" * count, relation["element_size"]), relation["element_size"])
                case["label"] += " (synthetic recognized range)"
                cases.append(case)
        for obj in objects[:4]:
            small = obj["inline_capacity"]
            for label, initial, capacity in (("short inline", "ABC", small),
                                              ("full inline", "A" * small, small),
                                              ("existing heap", "H" * (small + 1), (small + 1) * 2 - 1)):
                case = make_msvc_string_case(seed, obj["index"], initial, obj["char_width"], capacity, obj["heap_allocator"])
                case["label"] = f"Synthetic recognized string arg{obj['index']}: {label}"
                cases.append(case)
    for case in cases:
        for item in case["provenance"]:
            associated = ([obj for obj in objects if obj["index"] == item["index"]] +
                          [relation for relation in ranges if item["index"] in (relation["begin_index"], relation["end_index"])])
            if associated:
                item["recognition_evidence"] = copy.deepcopy(associated)
    return cases

def build_cases(analysis, max_cases=24, synthetic_graphs=True):
    """Return independent concrete test plans; generated state is always labeled.

    This is bounded input exploration, not constraint solving or reconstruction
    of the application's heap. Cases never merge literals from separate callers.
    """
    if not _plan_int(max_cases) or not 1 <= max_cases <= PLANNER_MAX_CASES:
        raise ValueError(f"max_cases must be between 1 and {PLANNER_MAX_CASES}")
    if not isinstance(analysis, dict):
        raise ValueError("analysis must be an object")
    if not isinstance(synthetic_graphs, bool):
        raise ValueError("synthetic_graphs must be true or false")
    if "signature" in analysis and analysis["signature"] is None:
        return {"cases": [], "notes": [], "blockers": ["No usable prototype; supply an explicit case plan"],
                "truncated": False}
    signature = analysis.get("signature") or analysis
    if not isinstance(signature, dict):
        raise ValueError("analysis.signature must be an object")
    parameters = analysis.get("parameters", signature.get("parameters"))
    result = {"cases": [], "notes": [], "blockers": [], "truncated": False}
    if signature.get("supported") is False:
        result["blockers"] = list(signature.get("problems") or ["The recovered calling convention is unsupported"])
        return result
    if not isinstance(parameters, list):
        result["blockers"].append("No usable prototype; supply an explicit case plan")
        return result
    if len(parameters) > PLANNER_MAX_ARGUMENTS:
        result["blockers"].append(f"More than {PLANNER_MAX_ARGUMENTS} arguments need an explicit plan")
        return result
    if any(not isinstance(p, dict) or p.get("index") != i + 1 for i, p in enumerate(parameters)):
        result["blockers"].append("Argument metadata must be contiguous and one-based")
        return result

    if analysis.get("profile_candidates"):
        profile_builder = globals().get("build_zydis_att_cases")
        if profile_builder is None:
            try:
                from library_profiles import build_zydis_att_cases as profile_builder
            except ImportError:
                result["notes"].append("Pinned library profiles are unavailable in this installation")
        if profile_builder is not None:
            profiled = profile_builder(analysis, max_cases)
            if profiled.get("cases"):
                return profiled

    facts = _plan_correlated_inputs(analysis, parameters)
    protected_objects = {item["index"] for item in facts["objects"]}
    protected_ranges = {item[key] for item in facts["ranges"] for key in ("begin_index", "end_index")}
    protected_arguments = protected_objects | protected_ranges
    result["recognized_inputs"] = {"objects": facts["objects"], "ranges": facts["ranges"]}
    result["rejected_input_hints"] = facts["rejected"]
    if facts["rejected"]:
        result["notes"].append(f"Ignored {len(facts['rejected'])} weak, unsupported or contradictory input hints")
    base = {"blocks": [], "args": []}
    base_provenance = []
    dimensions = []
    blocks_by_argument = {}
    callback_arguments = {slot.get("index") for slot in analysis.get("callback_slots", [])
                          if isinstance(slot, dict) and slot.get("role") == "code_pointer" and
                          slot.get("offset") is None and not slot.get("path")}
    for parameter in parameters:
        index, kind = parameter["index"], parameter.get("kind")
        width = _plan_width(parameter)
        accesses = _plan_accesses(analysis, index)
        is_pointer = (kind == "pointer" or index in protected_arguments or
                      kind == "int" and width == 8 and bool(accesses))
        if parameter.get("function_pointer") or index in callback_arguments:
            result["blockers"].append(f"Argument {index} is a function pointer; supply an explicit target")
            continue
        if kind not in ("int", "pointer", "f32", "f64") or width is None:
            result["blockers"].append(f"Argument {index} has an unsupported type or size")
            continue
        if kind == "f32" and width != 4 or kind == "f64" and width != 8:
            result["blockers"].append(f"Argument {index} has inconsistent floating-point width")
            continue
        if is_pointer:
            block, reference, error = _plan_buffer(parameter, accesses)
            if error:
                result["blockers"].append(error)
                continue
            base["blocks"].append(block)
            base["args"].append(reference)
            blocks_by_argument[index] = (block, reference)
            base_provenance.append({"index": index, "source": "synthetic zero-filled buffer",
                                    "value": copy.deepcopy(reference), "size": block["size"],
                                    "declared_kind": kind, "accesses": copy.deepcopy(accesses)})
            if kind == "int":
                reason = "a recognized object/range relationship" if index in protected_arguments else "direct dereference evidence"
                result["notes"].append(f"Argument {index} is treated as a pointer from {reason}")
            if _plan_pointer_fields(analysis, index):
                result["notes"].append(f"Argument {index} contains pointer fields; baseline pointees require explicit initialization or a separate synthetic graph case")
        else:
            value = {kind: 0.0} if kind in ("f32", "f64") else 0
            base["args"].append(value)
            base_provenance.append({"index": index, "source": "synthetic scalar test value",
                                    "value": copy.deepcopy(value), "declared_kind": kind})
            hints = [h for h in analysis.get("hints", []) if isinstance(h, dict) and
                     h.get("index") == index and h.get("offset") is None]
            core, boundaries, dimension_kind = _plan_parameter_values(parameter, hints)
            dimensions.append({"index": index, "kind": dimension_kind,
                               "core": core, "boundaries": boundaries,
                               "source": "synthetic values from hints and bounded scalar domains"})
    if result["blockers"]:
        return result
    fields, field_notes = _plan_field_dimensions(analysis, parameters, blocks_by_argument)
    fields = [field for field in fields if field["index"] not in protected_ranges and
              not (field["index"] in protected_objects and field["offset"] < 32 and
                   field["offset"] + field["width"] > 0)]
    dimensions.extend(fields)
    result["notes"].extend(field_notes)
    seen = set()
    attempted = 0

    def add_case(label, plan, provenance):
        nonlocal attempted
        key = json.dumps(plan, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if key in seen:
            return True
        seen.add(key)
        attempted += 1
        if len(result["cases"]) >= max_cases:
            result["truncated"] = True
            return False
        result["cases"].append({"id": f"case_{len(result['cases']) + 1:03d}",
                                "label": label, "plan": plan, "provenance": provenance})
        return True

    def finish():
        result["notes"].append("Each case starts from fresh synthetic memory; no case is a recovered process snapshot")
        result["notes"].append("Concrete tests do not force branches or establish complete path coverage")
        if result["truncated"]:
            result["notes"].append(f"Planning stopped at the {max_cases}-case budget; further combinations were omitted")
        result["notes"] = _plan_unique(result["notes"])
        result["candidate_count"] = attempted
        result["candidate_count_complete"] = not result["truncated"]
        return result

    object_cases = []
    for candidate in analysis.get("object_candidates", [])[:8]:
        if not isinstance(candidate, dict) or candidate.get("confidence") != "strong_pattern":
            continue
        index, source = candidate.get("index"), candidate.get("source_ea")
        if not _plan_int(index) or index in protected_arguments or not 1 <= index <= len(parameters):
            continue
        bindings = candidate.get("callback_bindings", [])
        if not isinstance(bindings, list) or not candidate.get("evidence"):
            continue
        keys = {(item.get("index"), tuple(item.get("path", [])), item.get("offset"))
                for item in bindings if isinstance(item, dict) and isinstance(item.get("path", []), list) and
                all(_plan_int(part) for part in item.get("path", [])) and
                _plan_int(item.get("index")) and _plan_int(item.get("offset"))}
        required = {(slot["index"], tuple(slot["path"]), slot["offset"])
                    for slot in _plan_callback_slots(analysis, index) if slot.get("optional") is not True}
        if not required.issubset(keys):
            result["notes"].append(f"Object candidate for argument {index} lacks a verified required callback")
            continue
        try:
            case = make_image_object_case({"plan": base, "provenance": base_provenance}, index,
                                          source, candidate.get("size"), bindings)
        except (ValueError, TypeError, KeyError) as error:
            result["notes"].append(f"Rejected object candidate for argument {index}: {error}")
            continue
        case["provenance"][index - 1]["evidence"] = copy.deepcopy(candidate["evidence"])
        object_cases.append(case)

    related_cases = _plan_related_cases({"plan": base, "provenance": base_provenance}, facts)
    for object_case in object_cases:
        if not add_case(object_case["label"], object_case["plan"], object_case["provenance"]):
            return finish()
    if related_cases:
        mutation_seed = related_cases[min(1, len(related_cases) - 1)]
        base = copy.deepcopy(mutation_seed["plan"])
        base_provenance = copy.deepcopy(mutation_seed["provenance"])
        result["notes"].append("Related ranges and recognized string objects use correlated synthetic initialization; protected fields are not independently mutated")
        result["notes"].append("Object recognition is an evidence-backed layout hypothesis, not proof of the original C++ type or caller state")
        if facts["objects"]:
            result["notes"].append("Existing string heap buffers use the recorded allocator-family hypothesis; a different target ownership convention can still stop execution")
    graph_case = None

    def mutation_case(mutations, suffix="", graph=False):
        source_plan = graph_case["plan"] if graph else base
        source_provenance = graph_case["provenance"] if graph else base_provenance
        plan = copy.deepcopy(source_plan)
        provenance = copy.deepcopy(source_provenance)
        labels = [_plan_apply(plan, provenance, dimension, value) for dimension, value in mutations]
        if graph:
            suffix += " (synthetic graph)"
        return add_case(", ".join(labels) + suffix, plan, provenance)

    if related_cases:
        for related_case in related_cases:
            if not add_case(related_case["label"], related_case["plan"], related_case["provenance"]):
                return finish()
    else:
        add_case("Zero scalars and zero-filled buffers", copy.deepcopy(base), copy.deepcopy(base_provenance))
    if _plan_callback_slots(analysis):
        result["notes"].append("Callback fields are code pointers; only verified IDB bindings or captured caller state can initialize them")
    if synthetic_graphs:
        graph_analysis = copy.deepcopy(analysis)
        for key in ("pointer_chains", "accesses"):
            graph_analysis[key] = [item for item in graph_analysis.get(key, []) if
                item.get("index") not in protected_ranges and
                not (item.get("index") in protected_objects and item.get("path") and
                     _plan_int(item["path"][0]) and item["path"][0] < 32 and item["path"][0] + 8 > 0)]
        graph_seed = {"plan": base, "provenance": base_provenance}
        graph = build_graph_case(graph_analysis, graph_seed)
        graph_case = graph["case"]
        result["notes"].extend(graph["notes"])
        result["graph_skipped_chains"] = graph["skipped_chains"]
        if graph_case is not None:
            if not add_case(graph_case["label"], graph_case["plan"], graph_case["provenance"]):
                return finish()

    valid_callers = 0
    for caller in analysis.get("caller_candidates", [])[:32]:
        if not isinstance(caller, dict) or not isinstance(caller.get("args"), list) or len(caller["args"]) != len(parameters):
            continue
        plan, provenance = copy.deepcopy(base), copy.deepcopy(base_provenance)
        known = 0
        for i, (parameter, value) in enumerate(zip(parameters, caller["args"])):
            if value is None:
                continue
            index = i + 1
            if index in protected_arguments:
                continue
            if index in blocks_by_argument:
                if value != 0 or not _plan_int(value):
                    continue
                concrete = 0
            elif parameter["kind"] == "int":
                concrete = _plan_integer(value, _plan_width(parameter), parameter.get("signed"))
                if concrete is None:
                    continue
            elif parameter["kind"] in ("f32", "f64"):
                if isinstance(value, dict):
                    value = value.get(parameter["kind"])
                if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                    continue
                if parameter["kind"] == "f32" and abs(value) > 3.4028234663852886e38:
                    continue
                concrete = {parameter["kind"]: float(value)}
            else:
                continue
            plan["args"][i] = concrete
            provenance[i]["source"] = "literal observed at one caller; runtime validity unverified"
            provenance[i]["value"] = copy.deepcopy(concrete)
            provenance[i]["caller"] = caller.get("caller")
            provenance[i]["expression_ea"] = caller.get("expression_ea")
            known += 1
        if known:
            if not add_case(f"Caller {caller.get('caller', '?')}: {known} literal inputs; remaining state synthetic", plan, provenance):
                return finish()
            valid_callers += 1
        if valid_callers >= 4:
            break

    longest = max((len(d["core"]) for d in dimensions), default=0)
    for position in range(longest):
        for dimension in dimensions:
            if position < len(dimension["core"]):
                if not mutation_case([(dimension, dimension["core"][position])]):
                    return finish()
                if graph_case is not None and not mutation_case([(dimension, dimension["core"][position])], graph=True):
                    return finish()

    pairs = [(left, right) for left, right in itertools.combinations(dimensions, 2)
             if not _plan_overlap(left, right)]
    for position in range(max((len(d["core"]) for d in dimensions), default=0)):
        for left, right in pairs:
            left_values = left["core"]
            right_values = right["core"]
            if not left_values or not right_values:
                continue
            left_value = left_values[min(position, len(left_values) - 1)]
            right_value = right_values[min(position, len(right_values) - 1)]
            if not mutation_case([(left, left_value), (right, right_value)], " (paired)"):
                return finish()
            if graph_case is not None and not mutation_case([(left, left_value), (right, right_value)], " (paired)", graph=True):
                return finish()

    longest = max((len(d["boundaries"]) for d in dimensions), default=0)
    for position in range(longest):
        for dimension in dimensions:
            if position < len(dimension["boundaries"]):
                if not mutation_case([(dimension, dimension["boundaries"][position])], " (boundary)"):
                    return finish()
                if graph_case is not None and not mutation_case([(dimension, dimension["boundaries"][position])], " (boundary)", graph=True):
                    return finish()
    return finish()

"""Read-only IDAPython adapter. IDA imports are delayed until construction."""

import importlib
import itertools
import hashlib

_IDA_ARGUMENT_REGISTERS = ("rcx", "rdx", "r8", "r9")
_IDA_ENVIRONMENT_MNEMONICS = frozenset((
    "syscall", "sysret", "sysenter", "sysexit", "int", "int1", "int3",
    "into", "iret", "iretd", "iretq", "hlt", "in", "out", "ins", "insb",
    "insw", "insd", "outs", "outsb", "outsw", "outsd", "cpuid", "rdtsc",
    "rdtscp", "rdpmc", "rdmsr", "wrmsr", "rdrand", "rdseed", "xgetbv",
    "xsetbv", "swapgs", "cli", "sti", "invlpg", "lgdt", "lidt", "ltr",
    "lldt", "retf", "retfq", "ud2", "vmcall", "vmmcall", "xrstor", "xsave",
))

def _ida_size(tif):
    try:
        n = int(tif.get_size())
    except (AttributeError, TypeError, ValueError, RuntimeError):
        return 0
    return n if 0 < n <= 0x10000000 else 0

def _ida_kind(tif):
    size = _ida_size(tif)
    if tif.is_void():
        return "void"
    if tif.is_ptr():
        return "pointer" if size == 8 else "unsupported"
    if tif.is_floating():
        return {4: "f32", 8: "f64"}.get(size, "unsupported")
    if tif.is_integral() or tif.is_enum():
        return "int" if size in (1, 2, 4, 8) else "unsupported"
    return "unsupported"

def _ida_location(index, kind):
    if index < 4:
        return "xmm%d" % index if kind in ("f32", "f64") else _IDA_ARGUMENT_REGISTERS[index]
    return "[rsp+0x%X]" % (0x28 + (index - 4) * 8)

def _ida_literal(expr, hr):
    op = expr.op
    if op == hr.cot_cast:
        value = _ida_literal(expr.x, hr)
        size = _ida_size(expr.type)
        if value is None or size not in (1, 2, 4, 8):
            return None
        value &= (1 << (size * 8)) - 1
    elif op == hr.cot_num:
        value = int(expr.numval())
        size = _ida_size(expr.type)
        if size not in (1, 2, 4, 8):
            return None
        value &= (1 << (size * 8)) - 1
    elif op == getattr(hr, "cot_neg", -1):
        value = _ida_literal(expr.x, hr)
        return -value if value is not None else None
    else:
        return None
    if expr.type.is_signed() and value & (1 << (size * 8 - 1)):
        value -= 1 << (size * 8)
    return value

class _CtreeStructures:
    """Structural candidates kept separate from stable scalar substitutions."""

    def __init__(self, facts):
        self.facts, self.hr = facts, facts.hr
        self.definitions, self.updates = {}, {}
        self.invalid, self.address_taken = set(), set()
        self.expressions, self.loops, self.stores = [], [], []
        self.relationships, self.object_hints = [], []

    def _variable(self, expr):
        return int(expr.v.idx) if expr.op == self.hr.cot_var else None

    def _strip(self, expr):
        for _ in range(24):
            if expr.op != self.hr.cot_cast:
                return expr
            if _ida_size(expr.type) != 8 or _ida_size(expr.x.type) != 8:
                return expr
            expr = expr.x
        return expr

    def _increment(self, expr):
        hr = self.hr
        idx = None
        delta = None
        if expr.op in {getattr(hr, name, -1) for name in ("cot_preinc", "cot_postinc", "cot_predec", "cot_postdec")}:
            idx = self._variable(expr.x)
            delta = -1 if expr.op in {getattr(hr, "cot_predec", -2), getattr(hr, "cot_postdec", -3)} else 1
        elif expr.op in {getattr(hr, "cot_asgadd", -1), getattr(hr, "cot_asgsub", -2)}:
            idx = self._variable(expr.x)
            delta = _ida_literal(expr.y, hr)
            if delta is not None and expr.op == getattr(hr, "cot_asgsub", -1):
                delta = -delta
        elif expr.op == hr.cot_asg and expr.y.op in (hr.cot_add, hr.cot_sub):
            idx = self._variable(expr.x)
            left = self._variable(expr.y.x)
            if idx is not None and left == idx:
                delta = _ida_literal(expr.y.y, hr)
                if delta is not None and expr.y.op == hr.cot_sub:
                    delta = -delta
        if idx is None or delta is None:
            return None
        stride = self.facts._stride(expr.x)
        return (idx, delta * stride) if stride is not None else None

    def _record(self, expr):
        hr = self.hr
        self.expressions.append(expr)
        increment = self._increment(expr)
        if increment is not None:
            self.updates.setdefault(increment[0], []).append(increment[1])
            return
        if expr.op == hr.cot_asg:
            idx = self._variable(expr.x)
            if idx is None:
                self.stores.append(expr)
            else:
                self.definitions.setdefault(idx, []).append(expr.y)
            return
        if expr.op == getattr(hr, "cot_ref", -1) and expr.x.op == hr.cot_var:
            self.address_taken.add(int(expr.x.v.idx))
        mutation_names = ("cot_asgadd", "cot_asgsub", "cot_asgmul", "cot_asgband", "cot_asgbor",
                          "cot_asgxor", "cot_asgshl", "cot_asgsshr", "cot_asgushr", "cot_preinc",
                          "cot_predec", "cot_postinc", "cot_postdec")
        if expr.op in {getattr(hr, name) for name in mutation_names if hasattr(hr, name)}:
            idx = self._variable(expr.x)
            if idx is not None:
                self.invalid.add(idx)

    def range_origin(self, expr, seen=None, depth=0):
        if depth > 24:
            return None
        expr = self._strip(expr)
        idx = self._variable(expr)
        if idx is None or idx in self.invalid or idx in self.address_taken:
            return None
        seen = set() if seen is None else set(seen)
        if idx in seen:
            return None
        increments = tuple(self.updates.get(idx, ()))
        if increments and (any(x <= 0 for x in increments) or len(set(increments)) != 1):
            return None
        if idx in self.facts.arg_indices:
            if self.definitions.get(idx):
                return None
            argument = self.facts.arg_indices[idx]
            param = self.facts.parameters[argument - 1]
            if param.get("size_bytes") != 8 or param.get("kind") not in ("int", "pointer"):
                return None
            return {"index": argument, "cursor": idx if increments else None,
                    "step": increments[0] if increments else 0}
        defs = self.definitions.get(idx, ())
        if len(defs) != 1:
            return None
        origin = self.range_origin(defs[0], seen | {idx}, depth + 1)
        if origin is None or origin["cursor"] is not None:
            return None
        if increments:
            origin = dict(origin, cursor=idx, step=increments[0])
        return origin

    def _range_address_origin(self, expr):
        expr = self._strip(expr)
        origin = self.range_origin(expr)
        if origin is not None:
            return origin
        if expr.op in (self.hr.cot_add, self.hr.cot_sub):
            delta = _ida_literal(expr.y, self.hr)
            if delta == 0:
                return self.range_origin(expr.x)
        if expr.op == getattr(self.hr, "cot_postinc", -1):
            return self.range_origin(expr.x)
        return None

    def _loop_items(self, loop, step):
        hr, maximum = self.hr, self.facts.maximum
        expressions = []
        class Visitor(hr.ctree_visitor_t):
            def __init__(self):
                super().__init__(hr.CV_FAST)
            def visit_expr(self, expr):
                expressions.append(expr)
                return int(len(expressions) >= maximum)
        Visitor().apply_to(loop.body, None)
        if step is not None:
            Visitor().apply_to(step, None)
        return expressions if len(expressions) < maximum else []

    def _comparisons(self, expr):
        hr = self.hr
        if expr.op == hr.cot_land:
            return self._comparisons(expr.x) + self._comparisons(expr.y)
        if expr.op in {getattr(hr, name) for name in (
                "cot_ne", "cot_eq", "cot_slt", "cot_ult", "cot_sle", "cot_ule", "cot_sgt", "cot_ugt", "cot_sge", "cot_uge")}:
            return [expr]
        return []

    def infer_ranges(self):
        seen = set()
        for loop, step, ea in self.loops:
            items = self._loop_items(loop, step)
            update_variables = [inc[0] for expr in items if (inc := self._increment(expr)) is not None]
            reads = []
            for expr in items:
                if expr.op not in (self.hr.cot_ptr, self.hr.cot_idx):
                    continue
                if expr.op == self.hr.cot_idx and _ida_literal(expr.y, self.hr) != 0:
                    continue
                origin = self._range_address_origin(expr.x)
                if origin is not None:
                    size = int(expr.ptrsize) if expr.op == self.hr.cot_ptr else _ida_size(expr.type)
                    reads.append((origin, size))
            for compare in self._comparisons(loop.expr):
                left, right = self.range_origin(compare.x), self.range_origin(compare.y)
                if left is None or right is None or left["index"] == right["index"]:
                    continue
                for begin, end, reverse in ((left, right, False), (right, left, True)):
                    width = begin["step"]
                    allowed = (self.hr.cot_sgt, self.hr.cot_ugt) if reverse else (self.hr.cot_slt, self.hr.cot_ult)
                    if compare.op != self.hr.cot_ne and compare.op not in allowed:
                        continue
                    if width not in (1, 2) or end["step"] or update_variables.count(begin["cursor"]) != 1:
                        continue
                    if not any(origin["index"] == begin["index"] and size == width for origin, size in reads):
                        continue
                    key = (begin["index"], end["index"], width)
                    if key in seen:
                        continue
                    seen.add(key)
                    self.relationships.append({"kind": "pointer_range", "begin_index": key[0], "end_index": key[1],
                        "element_size": width, "confidence": "strong_pattern", "evidence": [
                            "Loop at 0x%X compares a cursor derived from arg%d with arg%d" % (ea, key[0], key[1]),
                            "The loop advances that cursor by %d byte(s) and accesses matching-width elements at the cursor" % width,
                            "Begin and end derive from distinct 64-bit arguments; no address-taken or overwritten alias is accepted"],
                        "source": "ctree structural heuristic; not recovered runtime bounds"})

    def data_bases(self, expr, seen=None, depth=0):
        if depth > 24:
            return set()
        expr = self._strip(expr)
        seen = set() if seen is None else set(seen)
        idx = self._variable(expr)
        if idx is not None:
            if idx in self.invalid or idx in self.address_taken or self.updates.get(idx) or idx in seen:
                return set()
            if idx in self.facts.arg_indices:
                if self.definitions.get(idx):
                    return set()
                argument = self.facts.arg_indices[idx]
                param = self.facts.parameters[argument - 1]
                return {(argument, "inline", 0)} if param.get("size_bytes") == 8 and param.get("kind") in ("int", "pointer") else set()
            definitions = self.definitions.get(idx, ())
            if not 1 <= len(definitions) <= 4:
                return set()
            sources = [self.data_bases(rhs, seen | {idx}, depth + 1) for rhs in definitions]
            return set().union(*sources) if all(sources) else set()
        if expr.op in (self.hr.cot_ptr, self.hr.cot_memptr, self.hr.cot_idx):
            found = self.facts.memory_address(expr)
            if found is not None and not found[1] and found[2] == 0 and _ida_size(expr.type) == 8:
                return {(found[0], "heap", 0)}
        if expr.op in (self.hr.cot_add, self.hr.cot_sub):
            constant = _ida_literal(expr.y, self.hr)
            stride = self.facts._stride(expr.x)
            if constant is not None and stride is not None:
                bases = self.data_bases(expr.x, seen, depth + 1)
                delta = constant * stride * (-1 if expr.op == self.hr.cot_sub else 1)
                return {(index, mode, offset + delta) for index, mode, offset in bases}
        return set()

    def size_term(self, expr):
        source = self.facts.affine(expr)
        if source is not None and source[0]["offset"] == 16 and source[0]["size"] == 8:
            return source[0]["index"], 1, source[1]
        expr = self._strip(expr)
        if expr.op in {getattr(self.hr, "cot_mul", -1), getattr(self.hr, "cot_shl", -2)}:
            factor = _ida_literal(expr.y, self.hr)
            if expr.op == getattr(self.hr, "cot_shl", -1):
                factor = 1 << factor if factor is not None and 0 <= factor < 8 else None
            if factor is not None and 0 < factor <= 16:
                term = self.facts.affine(expr.x)
                if term is not None and term[0]["offset"] == 16 and term[0]["size"] == 8:
                    return term[0]["index"], factor, term[1] * factor
        return None

    def indexed_address(self, expr, depth=0):
        if depth > 16:
            return None
        expr = self._strip(expr)
        if expr.op == self.hr.cot_add:
            for base, index in ((expr.x, expr.y), (expr.y, expr.x)):
                bases, term = self.data_bases(base), self.size_term(index)
                stride = self.facts._stride(base)
                if bases and term is not None and stride is not None:
                    if all(item[0] == term[0] and item[2] == 0 for item in bases):
                        return term[0], {item[1] for item in bases}, term[1] * stride, term[2] * stride
            constant = _ida_literal(expr.y, self.hr)
            stride = self.facts._stride(expr.x)
            nested = self.indexed_address(expr.x, depth + 1)
            if nested is not None and constant is not None and stride is not None:
                return nested[0], nested[1], nested[2], nested[3] + constant * stride
        return None

    def element_store(self, store):
        lhs = store.x
        if lhs.op == self.hr.cot_ptr:
            result = self.indexed_address(lhs.x)
            width = int(lhs.ptrsize) or _ida_size(lhs.type)
        elif lhs.op == self.hr.cot_idx:
            bases, term = self.data_bases(lhs.x), self.size_term(lhs.y)
            width = _ida_size(lhs.type)
            stride = self.facts._stride(lhs.x)
            result = None
            if bases and term is not None and stride is not None and all(x[0] == term[0] and x[2] == 0 for x in bases):
                result = term[0], {x[1] for x in bases}, term[1] * stride, term[2] * stride
        else:
            return None
        if result is None or width not in (1, 2) or result[2] != width:
            return None
        return result[0], result[1], width, result[3], _ida_literal(store.y, self.hr) == 0

    def infer_objects(self):
        elements, increments, growth = [], set(), set()
        for store in self.stores:
            try:
                item = self.element_store(store)
                if item is not None:
                    elements.append(item)
                target = self.facts.memory_address(store.x)
                source = self.facts.affine(store.y)
                if (target is not None and not target[1] and target[2] == 16 and source is not None and
                        source[0]["index"] == target[0] and source[0]["offset"] == 16 and
                        source[0]["size"] == 8 and _ida_size(store.x.type) == 8 and source[1] == 1):
                    increments.add(target[0])
            except (AttributeError, TypeError, ValueError, RuntimeError, OverflowError):
                continue
        for expr in self.expressions:
            if expr.op != getattr(self.hr, "cot_bor", -1):
                continue
            for value, mask_expr in ((expr.x, expr.y), (expr.y, expr.x)):
                mask = _ida_literal(mask_expr, self.hr)
                source = self.facts.affine(value)
                if source is not None and source[0]["offset"] == 16 and source[0]["size"] == 8 and source[1] == 1 and mask in (7, 15):
                    growth.add((source[0]["index"], mask))
        for parameter in self.facts.parameters:
            index = parameter["index"]
            if parameter.get("size_bytes") != 8 or index not in increments:
                continue
            fields = {(x["offset"], x["size"]) for x in self.facts.accesses if x["index"] == index}
            if not {(16, 8), (24, 8)} <= fields:
                continue
            for width, capacity in ((1, 15), (2, 7)):
                if (index, capacity) not in growth:
                    continue
                boundary = any(h["index"] == index and h.get("offset") == 24 and h["kind"] == "compare" and
                    ((h["value"] == capacity and h.get("operator") in ("gt", "le")) or
                     (h["value"] == capacity + 1 and h.get("operator") in ("ge", "lt"))) for h in self.facts.hints)
                data = [x for x in elements if x[0] == index and x[2] == width and {"inline", "heap"} <= x[1]]
                if not boundary or not any(x[3] == 0 for x in data) or not any(x[3] == width and x[4] for x in data):
                    continue
                self.object_hints.append({"kind": "msvc_basic_string", "index": index, "char_width": width,
                    "size_offset": 16, "capacity_offset": 24, "buffer_offset": 0, "inline_capacity": capacity,
                    "confidence": "strong_pattern", "evidence": [
                        "The same object has 8-byte size/capacity fields at +16/+24 and increments its size",
                        "Capacity is compared with the small-buffer boundary %d" % (capacity + 1),
                        "Growth rounds size+1 using OR %d" % capacity,
                        "Element stores select either the object address or its pointer field at +0",
                        "%d-byte elements are stored at size and a zero terminator is stored at size+1" % width],
                    "source": "MSVC STL layout candidate from multiple ctree facts; not a symbol match"})

    def collect(self):
        facts, hr, structure = self.facts, self.hr, self
        class Visitor(hr.ctree_visitor_t):
            def __init__(self):
                super().__init__(hr.CV_FAST)
                self.count = 0
            def visit_expr(self, expr):
                self.count += 1
                if self.count > facts.maximum:
                    return 1
                structure._record(expr)
                return 0
            def visit_insn(self, insn):
                if insn.op == hr.cit_while:
                    structure.loops.append((insn.cwhile, None, int(insn.ea)))
                elif insn.op == hr.cit_do:
                    structure.loops.append((insn.cdo, None, int(insn.ea)))
                elif insn.op == hr.cit_for:
                    structure.loops.append((insn.cfor, insn.cfor.step, int(insn.ea)))
                return 0
        visitor = Visitor()
        visitor.apply_to(facts.cf.body, None)
        if visitor.count > facts.maximum:
            return [], []
        self.infer_ranges()
        self.infer_objects()
        return self.relationships, self.object_hints

class _CtreeCallbacks:
    """Code-pointer roles proved by their use as an indirect call operand."""

    def __init__(self, facts):
        self.facts, self.hr = facts, facts.hr

    def slot(self, expr):
        hr, facts = self.hr, self.facts
        expr = facts.unalias(expr)
        if expr.op == hr.cot_ptr and expr.type.is_func():
            expr = facts.unalias(expr.x)
        if expr.op == hr.cot_var:
            idx = int(expr.v.idx)
            if idx in facts.arg_indices and not facts.writes.get(idx):
                index = facts.arg_indices[idx]
                if facts.parameters[index - 1].get("size_bytes") == 8:
                    return index, (), None
            return None
        found = facts.memory_address(expr)
        size = int(expr.ptrsize) if expr.op == hr.cot_ptr else _ida_size(expr.type)
        if found is None or size != 8 or found[2] is None or len(found[1]) > 4:
            return None
        if any(not isinstance(offset, int) or abs(offset) > 65536 for offset in found[1] + (found[2],)):
            return None
        return found

    def nonnull_when(self, expr, truth, depth=0):
        """Slots tested nonzero by this branch condition; no path feasibility claim."""
        if depth > 24:
            return set()
        hr = self.hr
        expr = self.facts.unalias(expr)
        if expr.op == hr.cot_lnot:
            return self.nonnull_when(expr.x, not truth, depth + 1)
        if (expr.op == hr.cot_land and truth) or (expr.op == hr.cot_lor and not truth):
            return self.nonnull_when(expr.x, truth, depth + 1) | self.nonnull_when(expr.y, truth, depth + 1)
        if expr.op in (hr.cot_eq, hr.cot_ne):
            for value, zero in ((expr.x, expr.y), (expr.y, expr.x)):
                if _ida_literal(zero, hr) == 0:
                    slot = self.slot(value)
                    if slot is not None and truth == (expr.op == hr.cot_ne):
                        return {slot}
            return set()
        slot = self.slot(expr)
        return {slot} if truth and slot is not None else set()

    @staticmethod
    def contains(tree, expr):
        if tree is None:
            return False
        method = getattr(tree, "contains_expr", None)
        return bool(method(expr)) if callable(method) else False

    def collect(self):
        facts, hr, finder = self.facts, self.hr, self
        calls, guards = [], []
        class Visitor(hr.ctree_visitor_t):
            def __init__(self):
                super().__init__(hr.CV_FAST)
                self.count = 0
            def visit_expr(self, expr):
                self.count += 1
                if self.count > facts.maximum:
                    return 1
                if expr.op == hr.cot_call:
                    try:
                        found = finder.slot(expr.x)
                    except (AttributeError, TypeError, ValueError, RuntimeError, OverflowError):
                        found = None
                    if found is not None:
                        calls.append((expr, found))
                return 0
            def visit_insn(self, insn):
                if insn.op == hr.cit_if and len(guards) < 512:
                    guards.append((insn.cif, int(insn.ea)))
                return 0
        visitor = Visitor()
        visitor.apply_to(facts.cf.body, None)
        if visitor.count > facts.maximum:
            return []
        guard_index = {}
        for guard, ea in guards:
            try:
                for truth, branch in ((True, guard.ithen), (False, guard.ielse)):
                    if branch is not None:
                        for slot in self.nonnull_when(guard.expr, truth):
                            guard_index.setdefault(slot, []).append((branch, ea))
            except (AttributeError, TypeError, ValueError, RuntimeError, OverflowError):
                continue
        records, seen = [], set()
        for expr, slot in calls:
            callsite = int(expr.ea)
            callsite = callsite if 0 <= callsite < (1 << 64) - 1 else None
            key = slot, callsite
            if key in seen:
                continue
            seen.add(key)
            record = {"index": slot[0], "path": list(slot[1]), "offset": slot[2], "callsite": callsite,
                      "size": 8, "role": "code_pointer", "optional": None,
                      "evidence": ["This argument-derived value is the operand of an indirect call"],
                      "source": "ctree call operand; code-pointer role, not inferred callback behavior"}
            for branch, ea in guard_index.get(slot, ()):
                if self.contains(branch, expr):
                    record["optional"] = True
                    record["null_guard"] = ea
                    record["evidence"].append("An enclosing branch checks this same slot for nonzero before this call")
                    break
            if record["optional"] is None:
                record["evidence"].append("No enclosing null guard was established; a concrete callable target is needed when reached")
            records.append(record)
        return records

class _CtreeFacts:
    """Syntactic hints, never a proof that a path is reachable."""

    def __init__(self, hr, cfunc, parameters, maximum=20000):
        self.hr = hr
        self.cf = cfunc
        self.parameters = parameters
        indices = [int(x) for x in cfunc.argidx]
        if len(indices) != len(parameters) or len(indices) != len(set(indices)):
            raise ValueError("Hex-Rays argument mapping disagrees with the function prototype")
        self.arg_indices = {index: i + 1 for i, index in enumerate(indices)}
        self.maximum = maximum
        self.assignments = {}
        self.writes = {}
        self.accesses = []
        self.pointer_chains = []
        self.hints = []
        self.notes = []
        self.relationships, self.object_hints, self.callback_slots, self.address_scales = [], [], [], []
        self._seen_accesses = set()
        self._seen_chains = set()
        self._seen_hints = set()

    def _record_write(self, expr, rhs=None):
        if expr.op != self.hr.cot_var:
            return
        idx = int(expr.v.idx)
        self.writes[idx] = self.writes.get(idx, 0) + 1
        if rhs is not None:
            self.assignments[idx] = rhs

    def _alias(self, expr, seen):
        if expr.op != self.hr.cot_var:
            return None
        idx = int(expr.v.idx)
        if idx in self.arg_indices or idx in seen or self.writes.get(idx) != 1:
            return None
        return self.assignments.get(idx)

    def _stride(self, expr):
        if not expr.type.is_ptr():
            return 1
        n = int(expr.type.get_ptrarr_objsize())
        return n if 0 < n <= 1048576 else None

    def address(self, expr, seen=None, depth=0):
        if depth > 24:
            return None
        hr = self.hr
        seen = set() if seen is None else set(seen)
        op = expr.op
        if op == hr.cot_var:
            idx = int(expr.v.idx)
            if idx in self.arg_indices:
                if self.writes.get(idx):
                    return None
                return (self.arg_indices[idx], (), 0)
            rhs = self._alias(expr, seen)
            if rhs is not None:
                return self.address(rhs, seen | {idx}, depth + 1)
            return None
        if op == hr.cot_cast:
            if _ida_size(expr.type) != 8 or _ida_size(expr.x.type) != 8:
                return None
            return self.address(expr.x, seen, depth + 1)
        if op in (hr.cot_add, hr.cot_sub):
            sides = [(expr.x, expr.y, 1 if op == hr.cot_add else -1)]
            if op == hr.cot_add:
                sides.append((expr.y, expr.x, 1))
            for base, delta, sign in sides:
                found = self.address(base, seen, depth + 1)
                n = _ida_literal(delta, hr)
                stride = self._stride(base)
                if found is not None and n is not None and stride is not None:
                    index, path, offset = found
                    return (index, path, offset + sign * n * stride)
            return None
        if op == getattr(hr, "cot_ref", -1):
            return self.memory_address(expr.x, seen, depth + 1)
        if op in (hr.cot_ptr, hr.cot_memptr, hr.cot_idx):
            if _ida_size(expr.type) != 8:
                return None
            found = self.memory_address(expr, seen, depth + 1)
            if found is not None and len(found[1]) < 4:
                index, path, offset = found
                return (index, path + (offset,), 0)
        return None

    def memory_address(self, expr, seen=None, depth=0):
        if depth > 24:
            return None
        hr = self.hr
        if expr.op not in (hr.cot_ptr, hr.cot_memptr, hr.cot_idx):
            return None
        found = self.address(expr.x, seen, depth + 1)
        if found is None:
            return None
        index, path, offset = found
        if expr.op == hr.cot_memptr:
            offset += int(expr.m)
        elif expr.op == hr.cot_idx:
            count = _ida_literal(expr.y, hr)
            stride = self._stride(expr.x)
            if count is None or stride is None:
                return (index, path, None)
            offset += count * stride
        return index, path, offset

    def access(self, expr):
        found = self.memory_address(expr)
        if found is None:
            return
        index, path, offset = found
        size = _ida_size(expr.type)
        if expr.op == self.hr.cot_ptr:
            size = int(expr.ptrsize) or size
        size = size if 0 < size <= 1048576 else None
        ea = int(expr.ea)
        if path:
            key = index, path, offset, size
            if key not in self._seen_chains:
                self._seen_chains.add(key)
                self.pointer_chains.append({"index": index, "path": list(path), "offset": offset,
                                            "size": size, "ea": ea, "source": "ctree pointer chain"})
        else:
            key = index, offset, size
            if key not in self._seen_accesses:
                self._seen_accesses.add(key)
                self.accesses.append({"index": index, "offset": offset, "size": size,
                                      "ea": ea, "source": "ctree direct access"})

    def address_scale(self, expr):
        hr = self.hr
        if expr.op == hr.cot_idx:
            sides = [(expr.x, expr.y)]
        elif expr.op == hr.cot_add:
            sides = [(expr.x, expr.y), (expr.y, expr.x)]
        else:
            return
        for base, delta in sides:
            origin, stride = self.address(base), self._stride(base)
            if origin is None or origin[2] is None or stride is None or _ida_literal(delta, hr) is not None:
                continue
            value, scale = self.unalias(delta), 1
            if value.op == getattr(hr, "cot_mul", -1):
                for other, constant in ((value.x, value.y), (value.y, value.x)):
                    number = _ida_literal(constant, hr)
                    if number is not None and _ida_literal(other, hr) is None:
                        scale = number
                        break
            elif value.op == getattr(hr, "cot_shl", -1):
                number = _ida_literal(value.y, hr)
                if number is not None and 0 <= number < 20:
                    scale = 1 << number
            scale *= stride
            if not 1 < scale <= 65536:
                continue
            record = {"index": origin[0], "path": list(origin[1]), "offset": origin[2],
                      "scale": scale, "ea": int(expr.ea), "source": "ctree argument-derived base plus a dynamic scaled index"}
            if record not in self.address_scales and len(self.address_scales) < 128:
                self.address_scales.append(record)

    def affine(self, expr, seen=None, depth=0):
        """Return (source field, addend) for a single source plus constants."""
        if depth > 24:
            return None
        hr = self.hr
        seen = set() if seen is None else set(seen)
        op = expr.op
        if op == hr.cot_var:
            idx = int(expr.v.idx)
            if idx in self.arg_indices:
                if self.writes.get(idx):
                    return None
                p = self.parameters[self.arg_indices[idx] - 1]
                if p["kind"] == "int":
                    return ({"index": p["index"], "offset": None, "size": p["size_bytes"]}, 0)
                return None
            rhs = self._alias(expr, seen)
            return self.affine(rhs, seen | {idx}, depth + 1) if rhs is not None else None
        if op == hr.cot_cast:
            if _ida_size(expr.type) not in (1, 2, 4, 8):
                return None
            return self.affine(expr.x, seen, depth + 1)
        if op in (hr.cot_ptr, hr.cot_memptr, hr.cot_idx):
            found = self.memory_address(expr, seen, depth + 1)
            size = _ida_size(expr.type)
            if found is not None and not found[1] and found[2] is not None and size in (1, 2, 4, 8):
                return ({"index": found[0], "offset": found[2], "size": size}, 0)
            return None
        if op in (hr.cot_add, hr.cot_sub):
            sides = [(expr.x, expr.y, 1 if op == hr.cot_add else -1)]
            if op == hr.cot_add:
                sides.append((expr.y, expr.x, 1))
            for base, delta, sign in sides:
                source = self.affine(base, seen, depth + 1)
                value = _ida_literal(delta, hr)
                if source is not None and value is not None:
                    return source[0], source[1] + sign * value
        return None

    def unalias(self, expr, seen=None, depth=0):
        if depth > 24:
            return expr
        seen = set() if seen is None else set(seen)
        if expr.op == self.hr.cot_cast:
            return self.unalias(expr.x, seen, depth + 1)
        rhs = self._alias(expr, seen)
        if rhs is not None:
            return self.unalias(rhs, seen | {int(expr.v.idx)}, depth + 1)
        return expr

    def hint(self, value):
        if len(self.hints) >= 512:
            return
        key = tuple((k, value.get(k)) for k in ("index", "offset", "size", "kind", "value", "expected", "operator"))
        if key not in self._seen_hints:
            self._seen_hints.add(key)
            self.hints.append(value)

    def comparison(self, expr, value, operator, ea):
        hr = self.hr
        raw = self.unalias(expr)
        if raw.op == hr.cot_band:
            for base, mask_expr in ((raw.x, raw.y), (raw.y, raw.x)):
                source = self.affine(base)
                mask = _ida_literal(mask_expr, hr)
                if source is not None and source[1] == 0 and mask is not None:
                    width = source[0]["size"]
                    mask &= (1 << (8 * width)) - 1
                    self.hint(dict(source[0], kind="mask", value=mask, mask=mask,
                                   expected=value, operator=operator, ea=ea,
                                   source="ctree comparison; heuristic"))
                    return
        source = self.affine(expr)
        if source is not None:
            self.hint(dict(source[0], kind="compare", value=value - source[1],
                           operator=operator, ea=ea, source="ctree comparison; heuristic"))

    def condition(self, expr):
        hr = self.hr
        if expr.op in (hr.cot_land, hr.cot_lor):
            self.condition(expr.x)
            self.condition(expr.y)
        elif expr.op == hr.cot_lnot:
            self.comparison(expr.x, 0, "eq", int(expr.ea))
        else:
            names = ("cot_eq", "cot_ne", "cot_sge", "cot_uge", "cot_sle", "cot_ule", "cot_sgt", "cot_ugt", "cot_slt", "cot_ult")
            if expr.op not in {getattr(hr, n) for n in names}:
                self.comparison(expr, 0, "ne", int(expr.ea))

    def collect(self):
        hr = self.hr
        facts = self
        mutations = {getattr(hr, n) for n in (
            "cot_asgadd", "cot_asgsub", "cot_asgmul", "cot_asgband", "cot_asgbor",
            "cot_asgxor", "cot_asgshl", "cot_asgsshr", "cot_asgushr", "cot_preinc",
            "cot_predec", "cot_postinc", "cot_postdec") if hasattr(hr, n)}

        class Assignments(hr.ctree_visitor_t):
            def __init__(self):
                super().__init__(hr.CV_FAST)
                self.count = 0

            def visit_expr(self, expr):
                self.count += 1
                if self.count > facts.maximum:
                    return 1
                if expr.op == hr.cot_asg:
                    facts._record_write(expr.x, expr.y)
                elif expr.op in mutations:
                    facts._record_write(expr.x)
                elif expr.op == getattr(hr, "cot_ref", -1):

                    if expr.x.op == hr.cot_var:
                        facts.writes[int(expr.x.v.idx)] = 1000000
                return 0

        collector = Assignments()
        collector.apply_to(self.cf.body, None)
        if collector.count > self.maximum:
            return [], [], [], ["ctree exceeds the expression budget; hint extraction skipped"]
        operators = {getattr(hr, name): op for name, op in (
            ("cot_eq", "eq"), ("cot_ne", "ne"), ("cot_sge", "ge"), ("cot_uge", "ge"),
            ("cot_sle", "le"), ("cot_ule", "le"), ("cot_sgt", "gt"), ("cot_ugt", "gt"),
            ("cot_slt", "lt"), ("cot_ult", "lt"))}
        reverse = {"eq": "eq", "ne": "ne", "ge": "le", "le": "ge", "gt": "lt", "lt": "gt"}

        class Observations(hr.ctree_visitor_t):
            def __init__(self):
                super().__init__(hr.CV_FAST)

            def visit_expr(self, expr):
                try:
                    facts.access(expr)
                    facts.address_scale(expr)
                    if expr.op in operators:
                        right = _ida_literal(expr.y, hr)
                        left = _ida_literal(expr.x, hr)
                        if right is not None:
                            facts.comparison(expr.x, right, operators[expr.op], int(expr.ea))
                        elif left is not None:
                            facts.comparison(expr.y, left, reverse[operators[expr.op]], int(expr.ea))
                except (AttributeError, TypeError, ValueError, OverflowError, RuntimeError):
                    pass
                return 0

            def visit_insn(self, insn):
                try:
                    if insn.op == hr.cit_if:
                        facts.condition(insn.cif.expr)
                    elif insn.op == hr.cit_while:
                        facts.condition(insn.cwhile.expr)
                    elif insn.op == hr.cit_do:
                        facts.condition(insn.cdo.expr)
                    elif insn.op == hr.cit_for:
                        facts.condition(insn.cfor.expr)
                    elif insn.op == hr.cit_switch:
                        source = facts.affine(insn.cswitch.expr)
                        if source is not None:
                            for case in insn.cswitch.cases:
                                for value in itertools.islice(case.values, 128):
                                    facts.hint(dict(source[0], kind="enum", value=int(value) - source[1],
                                                    ea=int(insn.ea), source="ctree switch; heuristic"))
                except (AttributeError, TypeError, ValueError, OverflowError, RuntimeError):
                    pass
                return 0

        Observations().apply_to(self.cf.body, None)
        try:
            self.relationships, self.object_hints = _CtreeStructures(self).collect()
        except (AttributeError, TypeError, ValueError, RuntimeError, OverflowError) as exc:
            self.notes.append("Structural input analysis unavailable: %s" % exc)
        try:
            self.callback_slots = _CtreeCallbacks(self).collect()
        except (AttributeError, TypeError, ValueError, RuntimeError, OverflowError) as exc:
            self.notes.append("Callback-role analysis unavailable: %s" % exc)
        return self.accesses, self.hints, self.pointer_chains, self.notes

def _ida_indirect_pointer(raw, ea, read_reg):
    """Effective address of an x64 FF /2 or /4 operand; no guessed drefs."""
    registers = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                 "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
    i, rex = 0, 0
    while i < len(raw):
        byte = raw[i]
        if byte in (0x26, 0x2E, 0x36, 0x3E, 0xF2, 0xF3):
            i += 1
        elif 0x40 <= byte <= 0x4F:
            rex = byte
            i += 1
        else:
            break
    if i + 2 > len(raw) or raw[i] != 0xFF:
        return None
    modrm = raw[i + 1]
    mode, extension, rm = modrm >> 6, (modrm >> 3) & 7, modrm & 7
    if extension not in (2, 4) or mode == 3:
        return None
    i += 2
    base, index, rip_relative = 0, 0, False
    if rm == 4:
        if i >= len(raw):
            return None
        sib = raw[i]
        i += 1
        scale, idx, bas = 1 << (sib >> 6), (sib >> 3) & 7, sib & 7
        if idx != 4 or rex & 2:
            index = int(read_reg(registers[idx | (8 if rex & 2 else 0)])) * scale
        if mode != 0 or bas != 5:
            base = int(read_reg(registers[bas | (8 if rex & 1 else 0)]))
        displacement_size = 4 if mode == 0 and bas == 5 else (1 if mode == 1 else 4 if mode == 2 else 0)
    else:
        rip_relative = mode == 0 and rm == 5
        if not rip_relative:
            base = int(read_reg(registers[rm | (8 if rex & 1 else 0)]))
        displacement_size = 4 if rip_relative or mode == 2 else 1 if mode == 1 else 0
    if i + displacement_size != len(raw):
        return None
    displacement = int.from_bytes(raw[i:], "little", signed=True) if displacement_size else 0
    if rip_relative:
        base = ea + len(raw)
    return (base + index + displacement) & ((1 << 64) - 1)

class _CtreeStaticValues:
    """Bounded literal/global-address recovery; no execution of initializers."""

    def __init__(self, backend, hr, cfunc):
        self.backend, self.hr, self.cf = backend, hr, cfunc
        self.assignments, self.writes, self.stores = {}, {}, []
        self.arguments = set(int(x) for x in cfunc.argidx)
        values = self
        mutations = {getattr(hr, name) for name in (
            "cot_asgadd", "cot_asgsub", "cot_asgmul", "cot_asgband", "cot_asgbor", "cot_asgxor",
            "cot_asgshl", "cot_asgsshr", "cot_asgushr", "cot_preinc", "cot_predec", "cot_postinc", "cot_postdec") if hasattr(hr, name)}
        class Visitor(hr.ctree_visitor_t):
            def __init__(self):
                super().__init__(hr.CV_FAST)
                self.count = 0
            def visit_expr(self, expr):
                self.count += 1
                if self.count > 20000:
                    return 1
                if expr.op == hr.cot_asg:
                    values.stores.append(expr)
                    if expr.x.op == hr.cot_var:
                        idx = int(expr.x.v.idx)
                        values.assignments[idx] = expr.y
                        values.writes[idx] = values.writes.get(idx, 0) + 1
                elif expr.op in mutations or expr.op == hr.cot_ref:
                    if expr.x.op == hr.cot_var:
                        values.writes[int(expr.x.v.idx)] = 1000000
                return 0
        visitor = Visitor()
        visitor.apply_to(cfunc.body, None)
        self.valid = visitor.count <= 20000
        if not self.valid:
            self.stores = []

    def alias(self, expr):
        if expr.op != self.hr.cot_var:
            return None
        idx = int(expr.v.idx)
        return self.assignments.get(idx) if idx not in self.arguments and self.writes.get(idx) == 1 else None

    @staticmethod
    def stride(expr):
        if not expr.type.is_ptr():
            return 1
        size = int(expr.type.get_ptrarr_objsize())
        return size if 0 < size <= 65536 else None

    def resolve(self, expr, depth=0):
        if not self.valid or depth > 24:
            return None
        hr = self.hr
        alias = self.alias(expr)
        if alias is not None:
            return self.resolve(alias, depth + 1)
        if expr.op == hr.cot_cast:
            return self.resolve(expr.x, depth + 1) if _ida_size(expr.type) == 8 else None
        if expr.op == hr.cot_ref:
            return self.lvalue_address(expr.x, depth + 1)
        literal = _ida_literal(expr, hr)
        if literal is not None:
            return literal if 0 <= literal < 1 << 64 else None
        if expr.op == getattr(hr, "cot_obj", -1):
            ea = int(expr.obj_ea)
            is_array = getattr(expr.type, "is_array", lambda: False)
            if expr.type.is_func() or is_array() or self.backend.callable_identity(ea) is not None:
                return ea
            if _ida_size(expr.type) == 8:
                data = self.backend.bytes_at(ea, 8)
                return int.from_bytes(data, "little") if data is not None else None
        if expr.op in (hr.cot_add, hr.cot_sub):
            base, delta, stride = self.resolve(expr.x, depth + 1), _ida_literal(expr.y, hr), self.stride(expr.x)
            if base is not None and delta is not None and stride is not None:
                value = base + delta * stride * (-1 if expr.op == hr.cot_sub else 1)
                return value if 0 <= value < 1 << 64 else None
        if expr.op in {hr.cot_ptr, hr.cot_memptr, hr.cot_idx, getattr(hr, "cot_memref", -1)}:
            address = self.lvalue_address(expr, depth + 1)
            if address is not None and _ida_size(expr.type) == 8:
                data = self.backend.bytes_at(address, 8)
                return int.from_bytes(data, "little") if data is not None else None
        return None

    def lvalue_address(self, expr, depth=0):
        if not self.valid or depth > 24:
            return None
        hr = self.hr
        if expr.op == getattr(hr, "cot_obj", -1):
            return int(expr.obj_ea)
        if expr.op == getattr(hr, "cot_memref", -1):
            base = self.lvalue_address(expr.x, depth + 1)
            return base + int(expr.m) if base is not None else None
        if expr.op in (hr.cot_ptr, hr.cot_memptr, hr.cot_idx):
            base = self.resolve(expr.x, depth + 1)
            if base is None:
                return None
            if expr.op == hr.cot_memptr:
                return base + int(expr.m)
            if expr.op == hr.cot_idx:
                index, stride = _ida_literal(expr.y, hr), self.stride(expr.x)
                return base + index * stride if index is not None and stride is not None else None
            return base
        return None

class IdaBackend:
    def __init__(self):
        for name in ("ida_auto", "ida_bytes", "ida_funcs", "ida_ida", "ida_idaapi", "ida_idp",
                     "ida_kernwin", "ida_lines", "ida_nalt", "ida_name", "ida_segment", "ida_typeinf",
                     "ida_ua", "idautils", "idc"):
            setattr(self, name, importlib.import_module(name))
        self._instructions = {}
        self._segments = {}
        self._loaded = {}
        self._imports = None
        self._hexrays = None
        self._cfuncs = {}
        self._analysis = None
        self._image_chunks = None
        self.architecture = self.check_architecture()

    def check_architecture(self):
        info = self.ida_ida
        if not info.inf_is_64bit() or (info.inf_get_procname() or "").lower() != "metapc":
            raise RuntimeError("Function Emu supports x86-64 Windows ABI images; this IDB uses another architecture")
        if info.inf_get_filetype() not in (info.f_PE, info.f_BIN):
            raise RuntimeError("This version supports PE and raw images using the Windows x64 ABI")
        return "windows_x64"

    def wait_analysis(self):
        self.ida_auto.auto_wait()

    def cursor(self):
        return int(self.ida_kernwin.get_screen_ea())

    def cancelled(self):
        return bool(self.ida_kernwin.user_cancelled())

    def idb_path(self):
        return self.idc.get_idb_path() or ""

    @staticmethod
    def _field(segment, field):
        getter = getattr(segment, "get_" + field, None)
        return getter() if callable(getter) else getattr(segment, field)

    def segment(self, ea):
        api = self.ida_segment
        if hasattr(api, "segment_info_t") and hasattr(api, "get_segment_info"):
            seg = api.segment_info_t()
            if not api.get_segment_info(seg, ea, getattr(api, "GSI_NAME", 0)):
                return None
        else:
            seg = api.getseg(ea)
            if seg is None:
                return None
        start, end = int(seg.start_ea), int(seg.end_ea)
        if not start <= ea < end:
            return None
        if start not in self._segments:
            if callable(getattr(seg, "get_name", None)):
                name = str(seg.get_name())
            else:
                name = str(api.get_segm_name(seg) or "")
            self._segments[start] = {"start": start, "end": end, "name": name,
                                     "perm": int(self._field(seg, "perm")),
                                     "type": int(self._field(seg, "type")),
                                     "bitness": int(self._field(seg, "bitness"))}
        return self._segments[start]

    def loaded(self, ea, size):
        if size <= 0 or size > 1048576 or ea < 0 or ea + size > 1 << 64:
            return False
        key = (ea, size)
        if key not in self._loaded:
            seg = self.segment(ea)
            self._loaded[key] = bool(seg and ea + size <= seg["end"] and
                                     all(self.ida_bytes.is_loaded(x) for x in range(ea, ea + size)))
        return self._loaded[key]

    def is_bss(self, ea, size):
        seg = self.segment(ea)
        return bool(size > 0 and seg and ea + size <= seg["end"] and
                    seg["type"] == self.ida_segment.SEG_BSS)

    def readable(self, ea, size):
        seg = self.segment(ea)
        return bool(seg and size > 0 and ea + size <= seg["end"] and
                    seg["type"] != self.ida_segment.SEG_XTRN and
                    (not seg["perm"] or seg["perm"] & self.ida_segment.SEGPERM_READ) and
                    (self.loaded(ea, size) or self.is_bss(ea, size)))

    def writable(self, ea, size):
        seg = self.segment(ea)
        return bool(seg and size > 0 and ea + size <= seg["end"] and
                    seg["type"] != self.ida_segment.SEG_XTRN and
                    seg["perm"] & self.ida_segment.SEGPERM_WRITE and
                    not seg["perm"] & self.ida_segment.SEGPERM_EXEC and
                    (self.loaded(ea, size) or self.is_bss(ea, size)))

    def executable(self, ea):
        seg = self.segment(ea)
        return bool(seg and seg["bitness"] == 2 and seg["type"] != self.ida_segment.SEG_XTRN and
                    (seg["perm"] & self.ida_segment.SEGPERM_EXEC or
                     (not seg["perm"] and seg["type"] == self.ida_segment.SEG_CODE)))

    def bytes_at(self, ea, size):
        if self.loaded(ea, size):
            data = self.ida_bytes.get_bytes(ea, size)
            return bytes(data) if data is not None and len(data) == size else None
        if self.is_bss(ea, size):
            defined = [bool(self.ida_bytes.is_loaded(x)) for x in range(ea, ea + size)]
            if not any(defined):
                return bytes(size)
            data = self.ida_bytes.get_bytes(ea, size, self.ida_bytes.GMB_READALL)
            if data is None or len(data) != size:
                return None
            return bytes(byte if known else 0 for byte, known in zip(data, defined))
        return None

    def _function_info(self, ea):
        api = self.ida_funcs
        if hasattr(api, "func_entry_info_t") and hasattr(api, "get_func_entry_info"):
            func = api.func_entry_info_t()
            return func if api.get_func_entry_info(func, ea, 0) else None
        return api.get_func(ea)

    def local_function(self, ea):
        func = self._function_info(ea)
        return bool(func and func.start_ea == ea and self.executable(ea))

    def function(self, ea):
        func = self._function_info(ea)
        if func is None:
            raise RuntimeError("Place the cursor inside an analyzed function")
        entry = int(func.start_ea)
        if not self.executable(entry):
            raise RuntimeError("Selected function is not executable local code")
        flags = int(self._field(func, "flags"))
        return {"entry": entry, "end": int(func.end_ea), "name": self.ida_funcs.get_func_name(entry) or "sub_%X" % entry,
                "flags": flags, "thunk": bool(flags & self.ida_funcs.FUNC_THUNK)}

    def root_addresses(self, entry):
        return sorted(set(int(ea) for ea in self.idautils.FuncItems(entry)
                          if self.ida_bytes.is_code(self.ida_bytes.get_full_flags(ea)) and
                          self.ida_bytes.get_item_head(ea) == ea))

    def name_at(self, ea):
        return self.ida_name.get_name(ea) or ""

    def instruction(self, ea):
        if ea in self._instructions:
            return self._instructions[ea]
        flags = self.ida_bytes.get_full_flags(ea)
        func = self._function_info(ea)
        if (func is None or not self.executable(ea) or not self.ida_bytes.is_code(flags) or
                self.ida_bytes.get_item_head(ea) != ea):
            return None
        insn = self.ida_ua.insn_t()
        size = int(self.ida_ua.decode_insn(insn, ea))
        if not 1 <= size <= 15 or not self.loaded(ea, size):
            return None
        mnem = (self.idc.print_insn_mnem(ea) or "").lower()
        text = self.ida_lines.tag_remove(self.idc.generate_disasm_line(ea, 0) or "")
        target = None
        if insn.ops[0].type == self.ida_ua.o_near and (mnem.startswith("call") or mnem.startswith("j")):
            target = int(insn.ops[0].addr)
        raw = self.bytes_at(ea, size)
        prefixes = []
        for byte in raw:
            if byte in (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3) or 0x40 <= byte <= 0x4F:
                prefixes.append(byte)
            else:
                break
        value = {"address": ea, "size": size, "owner": int(func.start_ea), "mnemonic": mnem,
                 "text": text, "direct_target": target, "bytes": raw.hex(),
                 "environment": 0x64 in prefixes or 0x65 in prefixes or mnem in _IDA_ENVIRONMENT_MNEMONICS}
        self._instructions[ea] = value
        return value

    def imports(self):
        if self._imports is not None:
            return self._imports
        self._imports = {}
        for module in range(min(int(self.ida_nalt.get_import_module_qty()), 512)):
            module_name = self.ida_nalt.get_import_module_name(module) or ""
            def callback(ea, name, ordinal, module_name=module_name):
                self._imports[int(ea)] = {"symbol": str(name or "ordinal_%d" % ordinal),
                                         "module": module_name, "imported": True}
                return len(self._imports) < 65536
            self.ida_nalt.enum_import_names(module, callback)
            if len(self._imports) >= 65536:
                break
        return self._imports

    def _callable_import(self, ea):
        """An import address used as code, rather than as an IAT pointer slot.

        Import enumeration alone cannot distinguish those two roles. In
        particular, executing ``&__imp_malloc`` must not model ``malloc``.
        External segments can contain data imports too, so require a non-data,
        unbacked function symbol there; ordinary executable entries must decode.
        Dereferenced IAT operands are resolved separately in branch_target().
        """
        record = self.imports().get(ea)
        if not record:
            return None
        seg = self.segment(ea)
        if seg is None or seg["bitness"] != 2:
            return None
        flags = self.ida_bytes.get_full_flags(ea)
        if self.ida_bytes.is_data(flags) or self.ida_bytes.get_item_head(ea) != ea:
            return None
        if seg["type"] == self.ida_segment.SEG_XTRN:
            if self.ida_bytes.is_loaded(ea):
                return None
            tif = self.ida_typeinf.tinfo_t()
            if not self.ida_nalt.get_tinfo(tif, ea) or not tif.is_func():
                return None
            return dict(record, identity_source="IDA import with an unbacked, non-data external function symbol")
        if self.executable(ea) and self.instruction(ea) is not None:
            return dict(record, identity_source="IDA import at a decoded executable entry")
        return None

    def callable_identity(self, ea):
        if isinstance(ea, bool) or not isinstance(ea, int) or not 0 < ea < 1 << 64:
            return None
        imported = self._callable_import(ea)
        if imported:
            return dict(imported, kind="import", entry=ea)
        if self.local_function(ea) and self.instruction(ea) is not None:
            return {"kind": "local_function", "entry": ea, "symbol": self.name_at(ea)}
        return None

    def root_data_references(self, entry):
        records, code_owners = [], set()
        for reference in itertools.islice(self.idautils.DataRefsTo(entry), 256):
            reference = int(reference)
            seg = self.segment(reference)
            if seg is None:
                continue
            if self.executable(reference):
                func = self._function_info(reference)
                if func is not None:
                    code_owners.add(int(func.start_ea))
                continue
            if not self.readable(reference, 8):
                continue
            data = self.bytes_at(reference, 8)
            if data is None or int.from_bytes(data, "little") != entry:
                continue
            start = int(self.ida_bytes.get_item_head(reference))
            end = int(self.ida_bytes.get_item_end(reference))
            records.append({"ref_ea": reference, "target_ea": entry, "verified": True,
                            "item_start": start, "item_end": end,
                            "evidence": ["IDA data reference and the actual stored qword both identify the selected function"]})
        return records, sorted(code_owners)

    def object_candidate(self, index, base, size, slots, evidence):
        """One coherent IDB object. Callback values are never pooled across bases."""
        if not isinstance(base, int) or not isinstance(size, int) or not 0 < size <= 65536:
            return None
        if self.executable(base) or not self.readable(base, size) or not self.loaded(base, size):
            return None
        data = self.bytes_at(base, size)
        if data is None:
            return None
        relevant = [x for x in slots if x["index"] == index and isinstance(x.get("offset"), int)]
        bindings, seen = [], set()
        for slot in relevant:
            path, offset = tuple(slot.get("path", ())), slot["offset"]
            if (path, offset) in seen:
                continue
            seen.add((path, offset))
            current = base
            if path and not 0 <= path[0] <= size - 8:
                return None
            for pointer_offset in path:
                pointer = self.bytes_at(current + pointer_offset, 8)
                if pointer is None or not self.readable(current + pointer_offset, 8):
                    return None
                current = int.from_bytes(pointer, "little")
            if not path and not 0 <= offset <= size - 8:
                return None
            raw = self.bytes_at(current + offset, 8)
            if raw is None or not self.readable(current + offset, 8):
                return None
            target = int.from_bytes(raw, "little")
            matching = [x for x in relevant if tuple(x.get("path", ())) == path and x["offset"] == offset]
            if target == 0 and matching and all(x.get("optional") is True for x in matching):
                continue
            identity = self.callable_identity(target)
            if identity is None:
                return None
            bindings.append({"index": index, "path": list(path), "offset": offset, "target_ea": target,
                             "target_verified": True, "target_identity": identity, "source_object": base,
                             "slot_ea": current + offset,
                             "evidence": ["The stored IDB qword at this exact object field resolves to a validated callable target"]})
        return {"index": index, "source_ea": base, "size": size, "callback_bindings": bindings,
                "evidence": list(evidence), "confidence": "strong_pattern",
                "source": "one concrete IDB object; its runtime initialization and compatibility with other arguments are not assumed"}

    def discover_objects(self, analysis, root_references, initializer_owners):
        slots, accesses = analysis.get("callback_slots", []), analysis.get("accesses", [])
        indices = sorted({x["index"] for x in slots if isinstance(x.get("offset"), int)})
        seeds = {}
        for index in indices:
            offsets = [x.get("offset") + x.get("size", 8) for x in accesses
                       if x.get("index") == index and isinstance(x.get("offset"), int) and
                       isinstance(x.get("size"), int) and x["offset"] >= 0]
            offsets += [(x["path"][0] if x.get("path") else x["offset"]) + 8 for x in slots
                        if x["index"] == index and isinstance(x.get("offset"), int)]
            size = max(offsets or [32])
            if not 0 < size <= 65536:
                continue
            for caller in analysis.get("caller_candidates", []):
                objects = caller.get("object_addresses", [])
                base = objects[index - 1] if index <= len(objects) else None
                if isinstance(base, int):
                    seeds[(index, base)] = (size, ["A literal/global object address is passed as arg%d by a direct caller at 0x%X" %
                                                 (index, caller["expression_ea"])])
            for reference in root_references:
                start, end = reference["item_start"], reference["item_end"]
                if 0 < end - start <= 65536 and size <= end - start:
                    seeds.setdefault((index, start), (end - start, [
                        "One defined IDB data item contains the selected function pointer and all required root fields"]))
        candidates = []
        for (index, base), (size, evidence) in list(seeds.items())[:32]:
            candidate = self.object_candidate(index, base, size, slots, evidence)
            if candidate is not None:
                candidates.append(candidate)

        owners = set(initializer_owners)
        owners.update(x["caller"] for x in analysis.get("caller_candidates", []))
        for _, base in list(seeds)[:16]:
            for ea in itertools.islice(self.idautils.DataRefsTo(base), 16):
                func = self._function_info(int(ea))
                if func is not None:
                    owners.add(int(func.start_ea))
        initializers = []
        hr = self._hr()
        if hr is not None:
            for owner in sorted(owners)[:8]:
                if self.cancelled():
                    break
                try:
                    function = self._function_info(owner)
                    if function is None or int(function.end_ea) - int(function.start_ea) > 65536:
                        continue
                    cf = self._decompile(owner)
                    if cf is None:
                        continue
                    values = _CtreeStaticValues(self, hr, cf)
                    for store in values.stores[:1024]:
                        address, target = values.lvalue_address(store.x), values.resolve(store.y)
                        identity = self.callable_identity(target)
                        if address is None or identity is None or _ida_size(store.x.type) != 8:
                            continue
                        for (index, base), (size, _) in seeds.items():
                            if base <= address <= base + size - 8:
                                initializers.append({"index": index, "path": [], "offset": address - base,
                                    "target_ea": target, "target_verified": True, "target_identity": identity,
                                    "source_object": base, "initializer_function": owner, "assignment_ea": int(store.ea),
                                    "requires_initialization": True,
                                    "evidence": ["An explicit ctree assignment writes this function address to this exact global object field; execution was not assumed"]})
                except (AttributeError, TypeError, ValueError, RuntimeError, OverflowError):
                    continue
        return candidates, initializers[:256]

    def _import_thunk(self, entry):
        """Resolve only verified no-op/jump thunk chains to an actual import.

        Local names such as operator new, malloc, and j_j_free are not identities.
        Wrappers with any observable instruction continue to execute normally.
        """
        imports, chain, seen = self.imports(), [], set()
        target = entry
        def no_register(name):
            raise KeyError(name)
        for _ in range(8):
            record = self._callable_import(target)
            if record and chain:
                return dict(record, target=target, thunk_chain=chain,
                            identity_source="verified jump-only chain to IDA import")
            if target in seen:
                return None
            seen.add(target)
            func = self._function_info(target)
            if (func is None or int(func.start_ea) != target or
                    not int(self._field(func, "flags")) & self.ida_funcs.FUNC_THUNK):
                return None
            pc = target
            for _ in range(4):
                item = self.instruction(pc)
                if (item is None or item["owner"] != target or item["environment"] or
                        pc + item["size"] > int(func.end_ea)):
                    return None
                mnem = item["mnemonic"]
                if mnem in ("nop", "endbr64"):
                    pc += item["size"]
                    continue
                if mnem != "jmp":
                    return None
                chain.append({"entry": target, "branch": pc})
                insn = self.ida_ua.insn_t()
                if not self.ida_ua.decode_insn(insn, pc):
                    return None
                op = insn.ops[0]
                if op.type == self.ida_ua.o_near:
                    target = int(op.addr)
                    break
                if op.type == self.ida_ua.o_mem:
                    pointer_ea = int(op.addr)
                else:
                    try:
                        pointer_ea = _ida_indirect_pointer(bytes.fromhex(item["bytes"]), pc, no_register)
                    except (KeyError, ValueError, TypeError):
                        return None
                record = imports.get(pointer_ea)
                if record:
                    return dict(record, target=None, pointer_address=pointer_ea,
                                thunk_chain=chain, identity_source="verified jump-only chain to IDA import")
                return None
            else:
                return None
        return None

    def branch_target(self, ea, read_reg, read_memory):
        insn = self.ida_ua.insn_t()
        if not self.ida_ua.decode_insn(insn, ea):
            return {"target": None, "symbol": None, "imported": False}
        op = insn.ops[0]
        target = None
        pointer_ea = None
        imports = self.imports()
        if op.type == self.ida_ua.o_near:
            target = int(op.addr)
        elif op.type == self.ida_ua.o_reg:
            register = self.ida_idp.get_reg_name(op.reg, 8)
            try:
                target = int(read_reg(register.lower()))
            except (KeyError, ValueError, TypeError):
                pass
        elif op.type == self.ida_ua.o_mem:
            pointer_ea = int(op.addr)
        else:
            raw = self.bytes_at(ea, int(insn.size))
            try:
                pointer_ea = _ida_indirect_pointer(raw, ea, read_reg) if raw is not None else None
            except (KeyError, ValueError, TypeError):
                pointer_ea = None
        if pointer_ea is not None:
            record = imports.get(pointer_ea)
            if record:

                return dict(record, target=None, pointer_address=pointer_ea)
            data = read_memory(pointer_ea, 8)
            if data is not None and len(data) == 8:
                target = int.from_bytes(data, "little")
        if target is not None:
            record = self._callable_import(target)
            if record:
                return dict(record, target=target)
            record = self._import_thunk(target)
            if record:
                return record
        return {"target": target, "symbol": self.name_at(target) if target is not None else None,
                "imported": False, "pointer_address": pointer_ea}

    def _hr(self):
        if self._hexrays is False:
            return None
        if self._hexrays is None:
            try:
                module = importlib.import_module("ida_hexrays")
                self._hexrays = module if module.init_hexrays_plugin() else False
            except ImportError:
                self._hexrays = False
        return self._hexrays or None

    def _decompile(self, entry):
        if entry not in self._cfuncs:
            hr = self._hr()
            if hr is None:
                return None
            self._cfuncs[entry] = hr.decompile(entry)
        return self._cfuncs[entry]

    def describe_signature(self, tif, source):
        ti = self.ida_typeinf
        details = ti.func_type_data_t()
        if not tif.is_func() or not tif.get_func_details(details):
            return None
        cc = int(tif.get_cc())
        known = {getattr(ti, n) for n in ("CM_CC_VOIDARG", "CM_CC_CDECL", "CM_CC_STDCALL", "CM_CC_FASTCALL", "CM_CC_THISCALL") if hasattr(ti, n)}
        problems = []
        if cc not in known or tif.is_user_cc() or tif.is_vararg_cc():
            problems.append("Unknown, custom, variadic, or unsupported calling convention")
        kind = _ida_kind(details.rettype)
        if kind == "unsupported":
            problems.append("Unsupported return type; hidden aggregate return buffers are not inferred")
        if details.size() > 32:
            problems.append("More than 32 parameters")
        params = []
        for i in range(min(int(details.size()), 128)):
            arg = details[i]
            argkind = _ida_kind(arg.type)
            if argkind in ("unsupported", "void"):
                problems.append("Unsupported parameter type at argument %d" % (i + 1))
            item = {"index": i + 1, "name": str(arg.name or "a%d" % (i + 1)),
                    "type": str(arg.type), "kind": argkind, "size_bytes": _ida_size(arg.type),
                    "signed": bool(arg.type.is_signed()), "location": _ida_location(i, argkind)}
            if argkind == "pointer":
                pointed = arg.type.get_pointed_object()
                item["pointee_size"] = _ida_size(pointed)
                item["function_pointer"] = bool(pointed.is_func())
            if arg.type.is_enum():
                enum = ti.enum_type_data_t()
                if arg.type.get_enum_details(enum):
                    item["enum_values"] = [{"value": int(x.value), "name": str(x.name)} for x in itertools.islice(enum, 128)]
            params.append(item)
        return {"source": source, "prototype": str(tif), "count": int(details.size()),
                "parameters": params, "calling_convention": cc, "abi": "windows_x64",
                "return_type": str(details.rettype), "return_kind": kind,
                "return_size": _ida_size(details.rettype), "return_signed": bool(details.rettype.is_signed()),
                "supported": not problems, "problems": problems}

    def signature(self, entry):
        notes = []
        tif = self.ida_typeinf.tinfo_t()
        try:
            if self.ida_nalt.get_tinfo(tif, entry):
                sig = self.describe_signature(tif, "IDB type information")
                if sig is not None:
                    return sig, notes
        except Exception as exc:
            notes.append("IDB type query failed: %s" % exc)
        try:
            cf = self._decompile(entry)
            if cf is not None and cf.get_func_type(tif):
                sig = self.describe_signature(tif, "Hex-Rays inferred prototype")
                if sig is not None:
                    return sig, notes
        except Exception as exc:
            notes.append("Hex-Rays type query failed: %s" % exc)
        notes.append("No usable prototype; provide parameter metadata explicitly for custom runs")
        return None, notes

    def caller_candidates(self, entry, signature):
        backend = self
        hr = self._hr()
        if hr is None or signature is None:
            return [], ["Hex-Rays or a usable prototype is unavailable; caller constants not inspected"]
        params = signature["parameters"]
        callers, notes, candidates = set(), [], []
        refs = list(itertools.islice(self.idautils.CodeRefsTo(entry, False), 65))
        if len(refs) > 64:
            notes.append("Caller scan limited to 64 code references")
        for ea in refs[:64]:
            insn = self.instruction(ea)
            if not insn or not insn["mnemonic"].startswith("call") or insn["direct_target"] != entry:
                continue
            callers.add(insn["owner"])
        if len(callers) > 8:
            notes.append("Caller scan limited to 8 distinct functions")

        class Visitor(hr.ctree_visitor_t):
            def __init__(self, caller, static):
                super().__init__(hr.CV_FAST)
                self.caller, self.static = caller, static
                self.nodes = 0

            def visit_expr(self, expr):
                self.nodes += 1
                if self.nodes > 20000 or len(candidates) >= 32:
                    return 1
                if expr.op != hr.cot_call or expr.x.op != hr.cot_obj or int(expr.x.obj_ea) != entry or expr.a.size() != len(params):
                    return 0
                values, objects = [], []
                for i, p in enumerate(params):
                    value = _ida_literal(expr.a[i], hr)
                    if p["kind"] == "int":
                        values.append(value)
                    elif p["kind"] == "pointer" and value == 0:
                        values.append(0)
                    else:
                        values.append(None)
                    address = self.static.resolve(expr.a[i]) if p.get("size_bytes") == 8 else None
                    objects.append(address if address is not None and address > 0 and
                                   backend.readable(address, 1) and not backend.executable(address) else None)
                candidates.append({"caller": self.caller, "expression_ea": int(expr.ea), "args": values,
                                   "object_addresses": objects,
                                   "source": "literal call expression; not captured runtime state"})
                return 0

        for ea in sorted(callers)[:8]:
            if self.cancelled():
                notes.append("Caller scan cancelled")
                break
            func = self._function_info(ea)
            if func is None or func.end_ea - func.start_ea > 65536:
                notes.append("Skipped large caller at 0x%X" % ea)
                continue
            try:
                cf = self._decompile(ea)
                if cf is not None:
                    Visitor(ea, _CtreeStaticValues(self, hr, cf)).apply_to(cf.body, None)
            except Exception as exc:
                notes.append("Caller 0x%X could not be inspected: %s" % (ea, exc))
            if len(candidates) >= 32:
                break
        return candidates, notes

    def _root_code_digest(self, entry, addresses):
        """Versioned digest of root instruction locations and current IDB bytes.

        This intentionally excludes callees and data/environment state. Offsets
        permit rebasing; the replay guard also records the absolute entry.
        """
        if not addresses:
            return None
        digest = hashlib.sha256(b"function-emu root instructions v1\0")
        for ea in sorted(set(addresses)):
            insn = self.instruction(ea)
            if insn is None:
                return None
            data = bytes.fromhex(insn["bytes"])
            if not 1 <= len(data) <= 15 or len(data) != insn["size"]:
                return None
            digest.update(((ea - entry) & ((1 << 64) - 1)).to_bytes(8, "little"))
            digest.update(bytes((len(data),)))
            digest.update(data)
        return digest.hexdigest()

    def _input_file_digest(self):

        try:
            query = getattr(self.ida_nalt, "retrieve_input_file_sha256", None)
            data = query() if callable(query) else None
            return bytes(data).hex() if isinstance(data, (bytes, bytearray)) and len(data) == 32 else None
        except Exception:
            return None

    def analysis(self, cursor=None):
        function = self.function(self.cursor() if cursor is None else cursor)
        entry = function["entry"]
        root = self.root_addresses(entry)
        signature, notes = self.signature(entry)
        parameters = signature["parameters"] if signature else None
        accesses, hints, chains = [], [], []
        relationships, object_hints, callback_slots, address_scales = [], [], [], []
        if signature and signature["supported"]:
            try:
                cf = self._decompile(entry)
                if cf is not None:
                    facts = _CtreeFacts(self._hr(), cf, parameters)
                    accesses, hints, chains, extra = facts.collect()
                    relationships, object_hints = facts.relationships, facts.object_hints
                    callback_slots, address_scales = facts.callback_slots, facts.address_scales
                    notes.extend(extra)
                else:
                    notes.append("No decompiler available; direct pointer and branch hints are unavailable")
            except Exception as exc:
                notes.append("Argument-use analysis unavailable: %s" % exc)
            for p in parameters:
                for member in p.get("enum_values", []):
                    hints.append({"index": p["index"], "offset": None, "size": p["size_bytes"],
                                  "kind": "enum", "value": member["value"], "source": "declared enum member"})
        candidates, extra = self.caller_candidates(entry, signature)
        notes.extend(extra)
        calls = []
        for ea in root:
            insn = self.instruction(ea)
            if insn and insn["mnemonic"].startswith("call"):
                calls.append({"address": ea, "target": insn["direct_target"], "text": insn["text"]})
        version_fn = getattr(self.ida_kernwin, "get_kernel_version", None)
        ida_version = str(version_fn()) if callable(version_fn) else "unknown"
        self._analysis = dict(function, architecture=self.architecture, ida_version=ida_version,
                              image_base=int(self.ida_nalt.get_imagebase()),
                              root_code_sha256=self._root_code_digest(entry, root),
                              input_file_sha256=self._input_file_digest(),
                              signature=signature, parameters=parameters, accesses=accesses,
                              hints=hints, pointer_chains=chains, caller_candidates=candidates,
                              relationships=relationships, object_hints=object_hints,
                              callback_slots=callback_slots, address_scales=address_scales,
                              callback_bindings=[], object_candidates=[], profile_candidates=[], root_data_references=[],
                              root_addresses=root, static_instruction_count=len(root), calls=calls,
                              notes=notes, signature_supported=bool(signature and signature["supported"]))
        try:
            references, owners = self.root_data_references(entry)
            self._analysis["root_data_references"] = references
            objects, initializers = self.discover_objects(self._analysis, references, owners)
            self._analysis["object_candidates"] = objects
            self._analysis["callback_bindings"] = [binding for obj in objects for binding in obj["callback_bindings"]]
            self._analysis["initializer_callback_writes"] = initializers
        except Exception as exc:
            notes.append("Bounded static object discovery unavailable: %s" % exc)
        try:
            identify = globals().get("identify_zydis_att_candidates")
            if identify is None:
                identify = importlib.import_module("library_profiles").identify_zydis_att_candidates
            self._analysis["profile_candidates"] = identify(self._analysis, self.bytes_at, self.callable_identity)
        except ImportError:
            notes.append("Optional library profile module is unavailable")
        except Exception as exc:
            notes.append("Library profile validation unavailable: %s" % exc)
        return self._analysis

    def image_chunks(self):
        if self._image_chunks is not None:
            return self._image_chunks
        chunks = []
        total = 0
        for start in self.idautils.Segments():
            seg = self.segment(int(start))
            if seg is None or seg["type"] == self.ida_segment.SEG_XTRN:
                continue
            for ea in range(seg["start"], seg["end"], 65536):
                if self.cancelled():
                    raise RuntimeError("Image preparation cancelled")
                size = min(65536, seg["end"] - ea)
                total += size
                if total > 512 * 1024 * 1024:
                    raise RuntimeError("Image snapshot exceeds 512 MiB")
                data = self.ida_bytes.get_bytes(ea, size, self.ida_bytes.GMB_READALL)
                if data is None:
                    if any(self.ida_bytes.is_loaded(x) for x in range(ea, ea + size)):
                        raise RuntimeError("Could not read IDB-defined bytes at 0x%X" % ea)
                    data = bytes(size)
                if len(data) != size:
                    raise RuntimeError("Short IDB byte read at 0x%X" % ea)
                if seg["type"] == self.ida_segment.SEG_BSS:

                    defined = bytearray(data)
                    for offset in range(size):
                        if not self.ida_bytes.is_loaded(ea + offset):
                            defined[offset] = 0
                    data = bytes(defined)
                chunks.append((ea, bytes(data)))
        self._image_chunks = chunks
        return chunks

    def prepare_emulator(self):
        import flare_emu
        import unicorn
        span = int(self.ida_ida.inf_get_max_ea()) - int(self.ida_ida.inf_get_min_ea())
        if span <= 0 or span > 512 * 1024 * 1024:
            raise RuntimeError("IDB span exceeds the 512 MiB Flare-Emu image limit")
        helper = flare_emu.EmuHelper()
        if getattr(helper, "uc", None) is None:
            raise RuntimeError("Flare-Emu failed to construct its Unicorn instance")
        helper.resetEmuHooks()
        if helper.arch != unicorn.UC_ARCH_X86 or helper.mode != unicorn.UC_MODE_64:
            self.release_emulator(helper)
            raise RuntimeError("Flare-Emu did not initialize an x86-64 emulator")
        try:
            for ea, data in self.image_chunks():
                helper.uc.mem_write(ea, data)
        except Exception:
            self.release_emulator(helper)
            raise
        return helper

    @staticmethod
    def release_emulator(helper):
        if helper is None:
            return
        try:
            helper.resetEmuHooks()
        finally:
            try:
                helper.resetEmulatorMemory()
            finally:
                analysis_helper = getattr(helper, "analysisHelper", None)
                if analysis_helper is not None and getattr(analysis_helper, "eh", None) is helper:
                    analysis_helper.eh = None
                helper.uc = None

"""Read-only source for a debugger already suspended at a function entry."""

import importlib

class PausedSnapshotSource:
    GENERAL_REGISTERS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip")

    def __init__(self, backend, entry, max_read=1048576, max_total=32 * 1048576):
        self.backend, self.entry = backend, int(entry)
        self.dbg = getattr(backend, "ida_dbg", None) or importlib.import_module("ida_dbg")
        self.idd = getattr(backend, "ida_idd", None) or importlib.import_module("ida_idd")
        self.max_read, self.max_total, self.total_read = int(max_read), int(max_total), 0
        if not 0 < self.max_read <= 1048576 or not 0 < self.max_total <= 128 * 1048576:
            raise ValueError("Invalid debugger snapshot read limits")
        self._identity = self._current_identity()
        if self._identity[2] != self.entry:
            raise ValueError("Pause the debugger exactly at the selected function entry before taking a snapshot")
        self.registers = {}
        for name in self.GENERAL_REGISTERS:
            self.registers[name] = self._register(name, 64)
        self.registers["eflags"] = self._register("eflags", 32, alternate=("rflags", "efl"))
        self.registers["mxcsr"] = self._register("mxcsr", 32)
        for number in range(16):
            name = "xmm%d" % number
            self.registers[name] = self._register(name, 128)
        self.assert_stopped()
        self._ranges = self._memory_map()
        self.mapped_ranges = tuple((start, end) for start, end, _ in self._ranges) if self._ranges is not None else None
        self.metadata = {"source": "paused_debugger", "pid": self._identity[0], "tid": self._identity[1],
                         "entry": self.entry, "captured_rip": self.registers["rip"],
                         "memory_permissions_available": self._ranges is not None,
                         "mapped_ranges": [list(pair) for pair in self.mapped_ranges] if self.mapped_ranges is not None else None,
                         "max_read": self.max_read, "max_total": self.max_total,
                         "notes": ["Read-only debugger source; the process must remain suspended at this entry",
                                   "Memory is captured on demand, not a complete process snapshot",
                                   "Executable bytes must be checked against the IDB by the emulation engine"]}
        if self._ranges is None:
            self.metadata["notes"].append("Debugger memory permissions were unavailable")

    @staticmethod
    def _integer(value, width, name):
        if isinstance(value, (bytes, bytearray)):
            if len(value) != width 
                raise ValueError("Debugger register %s has an unexpected byte width" % name)
            value = int.from_bytes(value, "little")
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < (1 << width):
            raise ValueError("Debugger register %s is unavailable or has an unexpected type" % name)
        return value

    def _current_identity(self):
        try:
            if int(self.dbg.get_process_state()) != int(self.dbg.DSTATE_SUSP):
                raise ValueError("Debugger snapshot requires a suspended process")
            event = self.dbg.get_debug_event()
            if event is None:
                raise ValueError("Debugger process identity is unavailable")
            pid, tid = int(event.pid), int(self.dbg.get_current_thread())
            if pid < 0 or tid < 0 or pid == 0xFFFFFFFF or tid == 0xFFFFFFFF:
                raise ValueError("Debugger process or thread identity is unavailable")
            rip = self._integer(self.dbg.get_reg_val("RIP"), 64, "rip")
            return pid, tid, rip
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("Debugger identity could not be read: %s" % exc) from exc

    def assert_stopped(self):
        if self._current_identity() != self._identity:
            raise ValueError("Debugger process, selected thread, or instruction pointer changed during snapshot capture")

    def _register(self, name, width, alternate=None):
        aliases = () if alternate is None else ((alternate,) if isinstance(alternate, str) else tuple(alternate))
        error = None
        for spelling in (name,) + aliases:
            self.assert_stopped()
            try:
                result = self._integer(self.dbg.get_reg_val(spelling.upper()), width, name)
            except Exception as exc:
                error = exc
                self.assert_stopped()
                continue
            self.assert_stopped()
            return result
        raise ValueError("Cannot capture debugger register %s: %s" % (name, error)) from error

    def _memory_map(self):
        self.assert_stopped()
        try:
            query = getattr(self.idd, "dbg_get_memory_info", None)
            raw = query() if callable(query) else None
            if raw is None:
                return None

            if isinstance(raw, (tuple, list)) and len(raw) == 7 and isinstance(raw[0], int):
                raw = [raw]
            ranges = []
            for row in raw:
                if len(ranges) >= 65536 or not isinstance(row, (tuple, list)) or len(row) != 7:
                    return None
                start, end, permission = int(row[0]), int(row[1]), int(row[6])
                if not 0 <= start < end <= 1 << 64 or not 0 <= permission <= 7:
                    return None
                ranges.append((start, end, permission))
            ranges.sort()
            if any(a[1] > b[0] for a, b in zip(ranges, ranges[1:])):
                return None
            return ranges if ranges else None
        except Exception:
            return None
        finally:
            self.assert_stopped()

    def permissions(self, ea, size):
        self.assert_stopped()
        ea, size = int(ea), int(size)
        if size <= 0 or ea < 0 or ea + size > 1 << 64:
            raise ValueError("Invalid debugger memory range")
        if self._ranges is None:
            return None
        cursor, stop, combined = ea, ea + size, 7
        for start, end, permission in self._ranges:
            if end <= cursor:
                continue
            if start > cursor:
                break
            if not permission:
                return None
            combined &= permission
            cursor = min(stop, end)
            if cursor == stop:
                return {"read": bool(combined & 4), "write": bool(combined & 2),
                        "execute": bool(combined & 1)}
        return {"read": False, "write": False, "execute": False}

    def read_memory(self, ea, size):
        self.assert_stopped()
        ea, size = int(ea), int(size)
        if size <= 0 or size > self.max_read or ea < 0 or ea + size > 1 << 64:
            raise ValueError("Debugger memory read exceeds the allowed address or size range")
        if self.total_read + size > self.max_total:
            raise ValueError("Debugger snapshot byte limit reached")
        permission = self.permissions(ea, size)
        if permission is not None and not permission["read"]:
            raise ValueError("Debugger memory range is not readable")
        try:
            data = self.idd.dbg_read_memory(ea, size)
        except Exception as exc:
            raise ValueError("Debugger memory read failed at 0x%X: %s" % (ea, exc)) from exc
        finally:
            self.assert_stopped()
        if not isinstance(data, (bytes, bytearray)) or len(data) != size:
            raise ValueError("Debugger memory read at 0x%X was missing or incomplete" % ea)
        self.total_read += size
        return bytes(data)

    def code_bytes(self, ea, size):
        return self.read_memory(ea, size)

"""Session orchestration, reports, and the IDA entry point."""

import copy
import datetime
import html
import json
import os
import pathlib
import platform
import sys
import traceback

VERSION = "2.2.0"
REPORT_SCHEMA = 2
SESSION_DEFAULTS = {"max_cases": 24, "session_timeout_ms": 30000}
REPORT_DIRECTORY_ENV = "FUNC_EMU_OUTPUT_DIR"

def resolve_output_directory(directory=None, configured_directory=None):
    """Explicit argument > configuration > environment > user home."""
    if directory is None:
        directory = configured_directory
    if directory is None:
        directory = os.environ.get(REPORT_DIRECTORY_ENV) or None
    if directory is None:
        return pathlib.Path.home() / "func-emu" / "reports"
    path = os.fspath(directory)
    if not isinstance(path, str) or not path.strip() or "\0" in path:
        raise ValueError("output_directory must be a non-empty filesystem path")
    return pathlib.Path(os.path.expandvars(path)).expanduser().resolve()

def parse_configuration(raw):
    strict_keys(raw, {"schema_version", "mode", "max_cases", "session_timeout_ms", "limits", "cases", "synthetic_graphs", "target", "output_directory"}, "configuration")
    if raw.get("schema_version", 2) != 2:
        raise ValueError("This configuration uses an unsupported schema_version")
    mode = raw.get("mode", "auto")
    if mode not in ("auto", "manual", "snapshot"):
        raise ValueError("mode must be auto, manual or snapshot")
    max_cases = bounded_int(raw.get("max_cases", 24), 1, 128, "max_cases")
    timeout = bounded_int(raw.get("session_timeout_ms", 30000), 100, 300000, "session_timeout_ms")
    limits = Limits.parse(raw.get("limits"))
    target = raw.get("target", {})
    strict_keys(target, {"entry", "root_code_sha256", "input_file_sha256"}, "target")
    target = dict(target)
    if "entry" in target:
        target["entry"] = hex_addr(bounded_int(target["entry"], 0, U64_MASK, "target.entry"))
    for key in ("root_code_sha256", "input_file_sha256"):
        if key in target:
            if not isinstance(target[key], str) or not re.fullmatch(r"[A-Fa-f0-9]{64}", target[key]):
                raise ValueError(f"target.{key} must be a SHA-256 hexadecimal digest")
            target[key] = target[key].lower()
    synthetic_graphs = raw.get("synthetic_graphs", True)
    if not isinstance(synthetic_graphs, bool):
        raise ValueError("synthetic_graphs must be true or false")
    cases = raw.get("cases", [])
    if not isinstance(cases, list) or len(cases) > max_cases:
        raise ValueError("cases must be an array no longer than max_cases")
    if mode == "manual" and not cases:
        raise ValueError("Manual mode requires at least one complete case")
    if mode != "manual" and cases:
        raise ValueError("Use manual mode to execute explicit cases")
    result_cases = []
    for i, case in enumerate(cases):
        strict_keys(case, {"id", "label", "plan", "provenance", "expected"}, f"case {i + 1}")
        if not isinstance(case.get("label", ""), str):
            raise ValueError("case label must be text")
        normalize_plan(case.get("plan"), limits)
        result_cases.append({"id": f"case_{i + 1:03d}", "label": case.get("label", f"Manual case {i + 1}"),
                             "plan": copy.deepcopy(case["plan"]),
                             "provenance": [{"source": "explicit user configuration; runtime validity unverified"}]})
        if "expected" in case:
            expected = case["expected"]
            strict_keys(expected, {"output_block", "text", "status_u32"}, "expected")
            if not isinstance(expected.get("text"), str) or len(expected["text"]) > 65536:
                raise ValueError("expected.text must be text of at most 65536 characters")
            if expected.get("output_block") not in {b["name"] for b in case["plan"].get("blocks", [])}:
                raise ValueError("expected.output_block must name a declared input block")
            result_cases[-1]["expected"] = dict(expected, status_u32=bounded_int(expected.get("status_u32"),
                                                                               0, 0xFFFFFFFF, "expected.status_u32"))
    configuration = {"schema_version": 2, "mode": mode, "max_cases": max_cases,
                     "session_timeout_ms": timeout, "limits": dataclasses.asdict(limits), "cases": result_cases,
                     "synthetic_graphs": synthetic_graphs, "target": target}
    directory = raw.get("output_directory")
    if directory is not None:
        if not isinstance(directory, str) or not directory.strip() or "\0" in directory:
            raise ValueError("configuration.output_directory must be a non-empty path string or null")
        configuration["output_directory"] = directory
    return configuration

def validate_replay_target(configuration, analysis):
    """Guard accidental cross-binary replay; this is not a full process snapshot hash."""
    for key, expected in configuration.get("target", {}).items():
        actual = analysis.get(key)
        if key == "entry" and actual is not None:
            actual = hex_addr(as_int(actual))
        elif isinstance(actual, str):
            actual = actual.lower()
        if actual != expected:
            raise ValueError(f"Replay target mismatch for {key}: expected {expected}, found {actual}. "
                             "Open the intended function, or explicitly remove the target guard to adapt these inputs.")

def validate_case_signature(plan, analysis):
    signature = analysis.get("signature")
    if not signature:
        return ["No recovered prototype; captured registers are used directly" if "snapshot" in plan else
                "No recovered prototype; the supplied plan assumes ordinary Windows x64 argument placement"]
    if not signature.get("supported"):
        raise ValueError("Unsupported recovered ABI: " + "; ".join(signature.get("problems", [])))
    if "snapshot" in plan:
        return ["Arguments use the paused function-entry registers and stack; no synthetic values were assigned"]
    params = signature.get("parameters", [])
    if len(plan["args"]) != len(params):
        raise ValueError(f"Recovered prototype expects {len(params)} arguments, got {len(plan['args'])}")
    notes = []
    for p, arg in zip(params, plan["args"]):
        kind = p["kind"]
        if kind in ("f32", "f64"):
            if not isinstance(arg, dict) or set(arg) != {kind}:
                raise ValueError(f"Argument {p['index']} requires {{{kind}: number}}")
        elif isinstance(arg, dict):
            if "ref" not in arg:
                raise ValueError(f"Argument {p['index']} uses an integer/pointer location, not an XMM location")
            if kind == "int" and p.get("size_bytes") != 8:
                raise ValueError(f"Argument {p['index']} is too narrow to carry a synthetic pointer")
            if kind == "int":
                notes.append(f"Argument {p['index']}: buffer reference overrides a pointer-sized integer type")
    return notes

def session_summary(results, analysis):
    root = set(analysis.get("root_addresses", []))
    visited, returned_visited, edges = set(), set(), set()
    statuses = collections.Counter()
    cumulative = []
    for case in results:
        result = case["execution"]
        coverage = result.get("coverage", {})
        new = set(coverage.get("root_completed_addresses", [])) & root
        added = new - visited
        visited.update(new)
        if result.get("normal_return"):
            returned_visited.update(new)
        edges.update(tuple(edge) for edge in coverage.get("edges", []))
        statuses[result["status"]] += 1
        case["new_root_instructions"] = len(added)
        case["cumulative_root_percent"] = round(100 * len(visited) / len(root), 2) if root else None
        cumulative.append(case["cumulative_root_percent"])
    best = max(results, key=lambda x: (len(x["execution"].get("coverage", {}).get("root_completed_addresses", [])),
                                       x["execution"].get("normal_return", False)), default=None)
    return {"cases_run": len(results), "returned": sum(x["execution"].get("normal_return", False) for x in results),
            "statuses": dict(statuses), "root_instruction_total": len(root), "root_instructions_covered": len(visited),
            "root_union_percent": round(100 * len(visited) / len(root), 2) if root else None,
            "root_returned_cases_percent": round(100 * len(returned_visited) / len(root), 2) if root else None,
            "root_uncovered_addresses": sorted(root - visited), "distinct_edges_observed": len(edges),
            "cumulative_root_percent": cumulative, "best_coverage_case": best["id"] if best else None,
            "instruction_total_completed": sum(x["execution"].get("instructions", {}).get("completed", 0) for x in results),
            "abi_warning_cases": sum(bool(x["execution"].get("abi_violations")) for x in results),
            "meaning": "Union of completed root instructions across concrete cases, including partial cases. This is not branch/path completeness or proof of valid runtime inputs."}

def _check_expected_output(case, execution):
    expected = case.get("expected")
    if not expected:
        return
    check = {"checked": False, "matched": False, "expected": expected}
    if execution.get("normal_return"):
        blocks = {b["name"]: b for b in execution.get("blocks", [])}
        output = blocks.get(expected["output_block"], {})
        raw = bytes.fromhex(output.get("after_hex", ""))
        terminated = b"\0" in raw
        content = raw.split(b"\0", 1)[0]
        actual = content.decode("utf-8", errors="replace")
        actual_status = as_int(execution["registers_after"]["rax"]) & 0xFFFFFFFF
        check.update(checked=True, text=actual, status_u32=actual_status,
                     text_matched=terminated and content == expected["text"].encode("utf-8"),
                     status_matched=actual_status == as_int(expected["status_u32"]))
        check["matched"] = check["text_matched"] and check["status_matched"]
        if not check["matched"]:
            execution["status"] = "profile_mismatch"
            execution.setdefault("warnings", []).append("Returned output does not match this profile's known input; layout or implementation differs")
    execution["output_verification"] = check

def _null_callback_key(case, execution, analysis):
    stop = execution.get("stop", {})
    if (stop.get("kind") != "unresolved_callback" or stop.get("target") != "0x0" or
            not stop.get("unconditional_prefix") or case["plan"].get("initializers") or "snapshot" in case["plan"]):
        return None
    binding = stop.get("binding", {})
    if not binding.get("argument_indices") or "offset" not in binding:
        return None
    for index in binding["argument_indices"]:
        arg = case["plan"].get("args", [])[index - 1]
        if isinstance(arg, dict) and arg.get("ref") == binding.get("region"):
            offset = binding["offset"] - as_int(arg.get("offset", 0))
            matches = [slot for slot in analysis.get("callback_slots", []) if slot.get("index") == index and
                       not slot.get("path") and slot.get("offset") == offset and
                       slot.get("callsite") is not None and as_int(slot["callsite"]) == as_int(stop["pc"])]
            written = any(event.get("operation") == "write" and event.get("region") == binding["region"] and
                          event.get("offset", -999999) < binding["offset"] + 8 and
                          binding["offset"] < event.get("offset", -999999) + event.get("size", 0)
                          for event in execution.get("memory_events", []))
            if matches and not written and execution.get("memory_event_count", 0) <= 256:
                return {"argument": index, "offset": offset,
                        "site": stop.get("pc"), "blocked_case": case["id"]}
    return None

def _same_null_entry_callback(case, blocker, limits):
    """Prune only a proven straight-line entry call whose untouched input slot is null.

    Conditional paths, nested objects, manual suites and initializers are retained.
    This is not a general path-equivalence heuristic.
    """
    plan = case["plan"]
    if plan.get("initializers") or "snapshot" in plan:
        return False
    args = plan.get("args", [])
    index = blocker["argument"] - 1
    if index >= len(args) or not isinstance(args[index], dict) or "ref" not in args[index]:
        return False
    arg = args[index]
    raw = next((b for b in plan.get("blocks", []) if b["name"] == arg["ref"]), None)
    if raw is None or "image_address" in raw:
        return False
    offset = as_int(arg.get("offset", 0)) + blocker["offset"]
    normalized = normalize_plan(plan, limits)
    block = next(b for b in normalized["blocks"] if b["name"] == arg["ref"])
    if not 0 <= offset <= block["size"] - 8:
        return False
    if any(p["offset"] < offset + 8 and offset < p["offset"] + 8 for p in block["pointers"]):
        return False
    return block["data"][offset:offset + 8] == b"\0" * 8

def run_session(backend, analysis, configuration=None, progress=None, cancel=None, snapshot_source=None):
    configuration = parse_configuration(configuration or {"mode": "auto"})
    validate_replay_target(configuration, analysis)
    start = time.monotonic()
    deadline = start + configuration["session_timeout_ms"] / 1000.0
    if configuration["mode"] == "snapshot":
        source = snapshot_source or PausedSnapshotSource(backend, as_int(analysis["entry"]))
        snapshot_source = source
        planning = {"cases": [{"id": "case_001", "label": "Paused debugger function-entry state",
                                "plan": {"snapshot": {"registers": dict(source.registers), "pages": [],
                                         "metadata": dict(source.metadata),
                                         "max_pages": min(256, configuration["limits"]["max_memory"] 
                                "provenance": [{"source": "paused debugger; exact selected function entry"}]}],
                    "notes": [], "blockers": [], "truncated": False}
    elif configuration["mode"] == "auto":
        planning = build_cases(analysis, configuration["max_cases"], configuration["synthetic_graphs"])
    else:
        planning = {"cases": configuration["cases"], "notes": [], "blockers": [], "truncated": False}
    cases = planning["cases"]
    results = []
    skipped, entry_blockers = [], []
    termination = "completed"
    if planning.get("blockers"):
        termination = "analysis_blocked"
    for index, case in enumerate(cases):
        if cancel and cancel():
            termination = "cancelled"
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            termination = "session_timeout"
            break
        if configuration["mode"] == "auto":
            blocker = next((b for b in entry_blockers if _same_null_entry_callback(case, b, configuration["limits"])), None)
            if blocker:
                skipped.append({**copy.deepcopy(case), "reason": "same null callback in an unconditional entry call",
                                "blocked_by": dict(blocker)})
                continue
        if progress:
            progress(index, len(cases), case, None)
        raw_limits = dict(configuration["limits"])
        raw_limits["timeout_ms"] = max(1, min(raw_limits["timeout_ms"], int(remaining * 1000)))
        notes = []
        try:
            notes = validate_case_signature(case["plan"], analysis)
            execution = run_case(backend, case["plan"], Limits.parse(raw_limits), analysis, cancel,
                                 snapshot_source=snapshot_source) if snapshot_source is not None else run_case(
                                     backend, case["plan"], Limits.parse(raw_limits), analysis, cancel)
            _check_expected_output(case, execution)
        except Exception as exc:
            execution = {"status": "setup_error", "normal_return": False,
                         "stop": {"kind": "setup_error", "error": f"{type(exc).__name__}: {exc}"},
                         "return_value": None, "blocks": [], "instructions": {"attempted": 0, "completed": 0},
                         "coverage": {"root_completed_addresses": [], "root_attempted_addresses": [], "edges": []}}
        record = {**copy.deepcopy(case), "execution": execution, "validation_notes": notes}
        if "snapshot_input" in execution:
            record["plan"] = {"snapshot": execution.pop("snapshot_input")}
        if configuration["mode"] == "auto":
            blocker = _null_callback_key(case, execution, analysis)
            if blocker:
                entry_blockers.append(blocker)
        results.append(record)
        session_summary(results, analysis)
        if progress:
            progress(index + 1, len(cases), record, execution)
        if execution["status"] == "cancelled":
            termination = "cancelled"
            break
        if execution["status"] in ("setup_error", "hook_error", "engine_error"):
            termination = "tool_error"
            break
    summary = session_summary(results, analysis)
    if skipped and len(results) + len(skipped) == len(cases) and termination == "completed":
        termination = "completed_with_blocked_cases"
    elif len(results) + len(skipped) < len(cases) and termination == "completed":
        termination = "incomplete"
    summary["skipped_equivalent_entry_blockers"] = len(skipped)
    summary["verified_output_cases"] = sum(bool(c["execution"].get("output_verification", {}).get("matched")) for c in results)
    summary["profile_mismatches"] = sum(c["execution"]["status"] == "profile_mismatch" for c in results)
    try:
        import unicorn
        unicorn_version = getattr(unicorn, "__version__", "unknown")
    except ImportError:
        unicorn_version = "unavailable"
    return {"schema_version": REPORT_SCHEMA, "tool": "Function Emu", "version": VERSION,
            "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "environment": {"python": platform.python_version(), "platform": platform.platform(), "unicorn": unicorn_version,
                            "ida": analysis.get("ida_version", "unknown")},
            "function": analysis, "configuration": configuration,
            "planning": {key: value for key, value in planning.items() if key != "cases"},
            "planned_cases": len(cases), "session_status": termination,
            "elapsed_ms": round((time.monotonic() - start) * 1000, 3), "summary": summary, "cases": results,
            "skipped_cases": skipped,
            "assumptions": [
                "Ordinary Windows x64 scalar and pointer ABI; unsupported signatures are reported.",
                "Every case uses a fresh emulator; initializer phases share memory only within that case.",
                "Snapshot mode preserves captured registers and lazily copies real memory; the debuggee is not executed or modified.",
                "Generated arguments and pointer graphs are test inputs, not recovered application state.",
                "Prototype, caller constants and ctree hints may be incomplete or incorrect.",
                "No forced branches, skipped unknown calls, automatic null-page mapping, or operating-system API fabrication.",
                "Enabled memory, string and bounded CRT heap import models are recorded in each case.",
                "Structure and pointer-range presets preserve modeled invariants but remain hypotheses about runtime inputs.",
                "Heap memory has byte initialization and ownership tracking. Freed addresses stay quarantined; configured limits may cause allocation failure.",
                "Memory hooks can stop after part of an instruction has taken effect. Partial snapshots are not outputs.",
                "Code writes, exceptions, TLS, system calls and unsupported instructions stop execution.",
                "Normal return and high instruction coverage do not establish full semantics or state validity."]}

def _report_percent(value):
    return "n/a" if value is None else f"{value:.2f}%"

def _report_return(execution):
    returned = execution.get("return_value")
    if returned is None:
        return "—"
    pointer = returned.get("pointer")
    if pointer:
        strings = pointer.get("strings", {})
        string = max((strings.get("utf8", ""), strings.get("utf16le", "")), key=len)
        value = f"{pointer['block']}+0x{pointer['offset']:X}"
        return value + (" " + repr(string[:80]) if string else "")
    if returned.get("kind") == "void":
        return "void"
    if returned.get("typed") is not None:
        return str(returned["typed"])
    return "RAX=" + returned.get("raw_rax", "?")

def render_report_html(report):
    esc = lambda value: html.escape(str(value), quote=True)
    summary = report["summary"]
    function = report["function"]
    title = f"{function.get('name', 'Function')} · Function Emu {VERSION}"
    rows = []
    details = []
    for case in report["cases"]:
        result = case["execution"]
        coverage = result.get("coverage", {}).get("root_percent")
        changed = sum(b.get("changed_bytes", 0) for b in result.get("blocks", []))
        status = result["status"]
        color = "ok" if result.get("normal_return") and status != "profile_mismatch" else "stop"
        rows.append(f"<tr><td><a href='#{esc(case['id'])}'>{esc(case['id'])}</a></td><td>{esc(case['label'])}</td>"
                    f"<td class='{color}'>{esc(status)}</td><td>{result.get('instructions', {}).get('completed', 0)}</td>"
                    f"<td>{esc(_report_percent(coverage))}</td><td>{case.get('new_root_instructions', 0)}</td>"
                    f"<td>{esc(_report_return(result))}</td><td>{changed}</td></tr>")
        trace = "\n".join(f"{row['address']}  {row['text']}" for row in result.get("trace_tail", []))
        details.append(f"<details id='{esc(case['id'])}'><summary>{esc(case['id'])} — {esc(case['label'])}</summary>"
                       f"<h3>Inputs and provenance</h3><pre>{esc(json.dumps({'plan': case['plan'], 'provenance': case.get('provenance', [])}, indent=2))}</pre>"
                       f"<h3>Stop / missing state</h3><pre>{esc(json.dumps({'stop': result['stop'], 'missing_state': result.get('missing_state'), 'abi_violations': result.get('abi_violations', [])}, indent=2))}</pre>"
                       f"<h3>Return</h3><pre>{esc(json.dumps(result.get('return_value'), indent=2))}</pre>"
                       f"<h3>Structured outputs</h3><pre>{esc(json.dumps(result.get('object_views', []), indent=2))}</pre>"
                       f"<h3>Known-input output verification</h3><pre>{esc(json.dumps(result.get('output_verification'), indent=2))}</pre>"
                       f"<h3>Initializer execution</h3><pre>{esc(json.dumps([{'entry': p['entry'], 'label': p['label'], 'accepted': p['accepted'], 'stop': p['execution']['stop'], 'instructions': p['execution'].get('instructions')} for p in result.get('initialization', [])], indent=2))}</pre>"
                       f"<h3>Buffer changes</h3><pre>{esc(json.dumps([{k: b[k] for k in ('name', 'address', 'size', 'changed_bytes', 'changed_ranges', 'string_previews') if k in b} for b in result.get('blocks', [])], indent=2))}</pre>"
                       f"<h3>Captured memory changes</h3><pre>{esc(json.dumps(result.get('snapshot_changes'), indent=2))}</pre>"
                       f"<h3>Heap and modeled calls</h3><pre>{esc(json.dumps({'heap': {k: v for k, v in result.get('heap', {}).items() if k != 'allocations'}, 'calls': result.get('calls', [])}, indent=2))}</pre>"
                       f"<h3>Last instructions reached</h3><pre>{esc(trace)}</pre></details>")
    points = []
    values = summary["cumulative_root_percent"]
    for i, value in enumerate(values):
        if value is not None:
            points.append(f"{40 + 700 * i / max(1, len(values) - 1):.2f},{170 - 1.4 * value:.2f}")
    chart = ("<svg viewBox='0 0 780 200' role='img' aria-label='Cumulative completed root instruction coverage'>"
             "<path d='M40 30V170H740' fill='none' stroke='#9ca3af'/><text x='2' y='34'>100%</text>"
             "<text x='12' y='174'>0%</text><text x='40' y='194'>Case 1</text>"
             f"<text x='670' y='194'>Case {len(values)}</text><polyline fill='none' stroke='#2563eb' stroke-width='3' points='{' '.join(points)}'/></svg>")
    blockers = report["planning"].get("blockers", [])
    notes = report["planning"].get("notes", [])
    return ("<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>"
            f"<title>{esc(title)}</title><style>body{{font:15px/1.5 system-ui,sans-serif;color:#17233a;background:#f4f6fa;margin:0;padding:32px}}"
            "main{max-width:1180px;margin:auto}h1{font-size:28px;margin-bottom:4px}h2{font-size:20px;margin-top:30px}h3{font-size:15px}"
            ".sub{color:#516174}.cards{display:flex;gap:12px;flex-wrap:wrap;margin:24px 0}.card{background:white;border:1px solid #dce1ea;border-radius:10px;padding:18px;flex:1;min-width:170px}.big{font-size:28px;font-weight:650}"
            "table{border-collapse:collapse;background:white;width:100%;font-size:13px}th,td{text-align:left;padding:10px;border-bottom:1px solid #e5e7eb;vertical-align:top}th{background:#e8edf5}.scroll{overflow:auto}"
            "a{color:#1d4ed8}.ok{color:#167345}.stop{color:#925016}pre{overflow:auto;padding:14px;background:#edf1f7;font-size:12px;border-radius:6px;max-height:450px}"
            "details{background:#fff;margin:12px 0;padding:14px;border:1px solid #dce1ea;border-radius:8px}summary{cursor:pointer;font-weight:600}svg{max-width:850px;width:100%;background:#fff;border-radius:8px}svg text{font:12px system-ui;fill:#516174}"
            "li{margin:5px 0}.note{border-left:3px solid #5471a6;padding:8px 14px;background:#e8eef8}code{font-size:13px}</style>"
            f"<main><h1>{esc(title)}</h1><p class='sub'>{esc(function.get('signature', {}).get('prototype', '') if function.get('signature') else 'Prototype unavailable')} · {esc(hex_addr(as_int(function['entry'])))} · {esc(report['created_utc'])}</p>"
            f"<div class='cards'><div class='card'>Cases completed<div class='big'>{summary['cases_run']} / {report['planned_cases']}</div></div>"
            f"<div class='card'>Normal returns<div class='big'>{summary['returned']}</div></div><div class='card'>Root instruction union<div class='big'>{esc(_report_percent(summary['root_union_percent']))}</div></div>"
            f"<div class='card'>Session<div class='big' style='font-size:21px'>{esc(report['session_status'])}</div></div></div>"
            f"<p class='note'>{esc(summary['meaning'])}</p><h2>Cumulative instruction coverage</h2>{chart}"
            f"<h2>Cases</h2><div class='scroll'><table><thead><tr><th>Case</th><th>Input</th><th>Stop</th><th>Completed steps</th><th>Root</th><th>New</th><th>Return</th><th>Changed bytes</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>"
            f"<h2>Planning notes</h2><ul>{''.join('<li>' + esc(x) + '</li>' for x in blockers + notes)}</ul>"
            f"<p>Known-input outputs verified: {summary.get('verified_output_cases', 0)}. Profile mismatches: {summary.get('profile_mismatches', 0)}. "
            f"Cases blocked by the same unconditional null callback: {summary.get('skipped_equivalent_entry_blockers', 0)}.</p>"
            f"<details><summary>Blocked cases retained for review</summary><pre>{esc(json.dumps(report.get('skipped_cases', []), indent=2))}</pre></details>"
            f"<h2>Case details</h2>{''.join(details)}<h2>Assumptions</h2><ul>{''.join('<li>' + esc(x) + '</li>' for x in report['assumptions'])}</ul></main></html>")

def save_session(report, directory=None):
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    entry = as_int(report["function"]["entry"])
    stem = f"emu_{entry:X}_{stamp}"
    folder = resolve_output_directory(directory, report.get("configuration", {}).get("output_directory"))
    candidates = [folder]
    last_error = None
    for folder in candidates:
        try:
            folder.mkdir(parents=True, exist_ok=True)
            paths = {"json": folder / (stem + ".json"), "html": folder / (stem + ".html"),
                     "replay": folder / (stem + "_replay.json")}
            replay = {"schema_version": 2, "mode": "manual", "max_cases": max(1, report["summary"]["cases_run"]),
                      "session_timeout_ms": report["configuration"]["session_timeout_ms"],
                      "limits": report["configuration"]["limits"],
                      "cases": [{"label": c["label"], "plan": c["plan"],
                                 **({"expected": c["expected"]} if "expected" in c else {})} for c in report["cases"]]}
            if not replay["cases"]:
                replay = copy.deepcopy(report["configuration"])

            replay.pop("output_directory", None)
            replay["target"] = {"entry": hex_addr(entry)}
            for key in ("root_code_sha256", "input_file_sha256"):
                digest = report["function"].get(key)
                if isinstance(digest, str) and re.fullmatch(r"[a-fA-F0-9]{64}", digest):
                    replay["target"][key] = digest.lower()

            payloads = {"json": json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + "\n",
                        "html": render_report_html(report),
                        "replay": json.dumps(replay, indent=2, ensure_ascii=True, allow_nan=False) + "\n"}
            for kind, path in paths.items():
                temp = path.with_suffix(path.suffix + ".tmp")
                try:
                    with temp.open("x", encoding="utf-8", newline="\n") as handle:
                        handle.write(payloads[kind])
                    os.replace(temp, path)
                finally:
                    if temp.exists():
                        temp.unlink()
            return {key: str(path) for key, path in paths.items()}
        except OSError as exc:
            last_error = exc
    raise OSError(f"Unable to save report in {folder}: {last_error}") from last_error

def print_case(case, execution):
    coverage = execution.get("coverage", {}).get("root_percent")
    steps = execution.get("instructions", {}).get("completed", 0)
    print(f"[function-emu] {case['id']}  {execution['status']}  steps={steps}  root={_report_percent(coverage)}  new={case.get('new_root_instructions', 0)}  return={_report_return(execution)}")
    if not execution.get("normal_return"):
        print("[function-emu]   " + json.dumps(execution["stop"], ensure_ascii=True))
        sources = (execution.get("missing_state") or {}).get("possible_pointer_sources", [])
        if sources:
            first = sources[0]
            print(f"[function-emu]   possible pointer source: {first.get('region')} offset {first.get('offset')} contained {first.get('value')} (candidate, not proven dataflow)")
    if execution.get("abi_violations"):
        print("[function-emu]   ABI warning: " + ", ".join(execution["abi_violations"]))
    for view in execution.get("object_views", []):
        if view.get("valid_layout"):
            label = "output" if execution.get("normal_return") else "partial object state"
            print(f"[function-emu]   arg{view['argument']} {label}: {view['text']!r} "
                  f"(length={view['length']}, capacity={view['capacity']}, {view['storage']})")
    verification = execution.get("output_verification")
    if verification and verification.get("checked"):
        label = "matched known input" if verification.get("matched") else "PROFILE MISMATCH"
        print(f"[function-emu]   output: {verification['text']!r} ({label}; status={hex_addr(verification['status_u32'])})")
    for phase in execution.get("initialization", []):
        print(f"[function-emu]   initializer {phase['entry']}: {phase['execution']['status']}; accepted={phase['accepted']}")
    captured = execution.get("snapshot_changes")
    if captured:
        print(f"[function-emu]   captured: {captured['captured_pages']} pages; {captured['changed_bytes']} changed bytes in private emulator memory")
    heap = execution.get("heap", {})
    if heap.get("allocation_count"):
        print(f"[function-emu]   heap: {heap['allocation_count']} allocations, {heap['live_bytes']} live bytes")

def default_configuration():
    return {"schema_version": 2, "mode": "auto", "max_cases": 24,
            "session_timeout_ms": 30000, "synthetic_graphs": True, "limits": dataclasses.asdict(Limits())}

def run_at(entry=None, configuration=None, output_directory=None, interactive=False):
    """Programmatic IDA entry point; no UI prompts unless interactive=True.

    output_directory overrides the configuration, FUNC_EMU_OUTPUT_DIR, and default.
    """
    import ida_auto
    import ida_kernwin
    ida_auto.auto_wait()
    backend = IdaBackend()
    analysis = backend.analysis(entry if entry is not None else ida_kernwin.get_screen_ea())
    signature = analysis.get("signature") or {}
    print(f"\n[function-emu {VERSION}] {analysis.get('name')} at {hex_addr(analysis['entry'])}")
    print("[function-emu] " + (signature.get("prototype") or "No recovered prototype"))
    print(f"[function-emu] {len(analysis.get('root_addresses', []))} static root instructions; {len(analysis.get('hints', []))} input hints")
    for p in analysis.get("parameters") or []:
        print(f"[function-emu] arg{p['index']}: {p.get('name', '')} {p.get('type', p['kind'])} -> {p.get('location', '?')}")
    for relationship in analysis.get("relationships", []):
        if relationship.get("kind") == "pointer_range":
            print(f"[function-emu] Range candidate: arg{relationship['begin_index']} .. arg{relationship['end_index']} "
                  f"({relationship['element_size']}-byte elements)")
    for obj in analysis.get("object_hints", []):
        if obj.get("kind") == "msvc_basic_string":
            print(f"[function-emu] Object candidate: arg{obj['index']} MSVC basic_string, "
                  f"{obj['char_width']}-byte elements, inline capacity {obj['inline_capacity']}")
    for candidate in analysis.get("profile_candidates", []):
        print("[function-emu] Compatible library profile: " + str(candidate.get("profile_id", candidate.get("kind", "verified preset candidate"))))
    for candidate in analysis.get("object_candidates", [])[:8]:
        print(f"[function-emu] Initialized object candidate: arg{candidate.get('index')} at {candidate.get('source_ea')}")
    if analysis.get("callback_slots"):
        print(f"[function-emu] {len(analysis['callback_slots'])} callback fields detected; code pointers are excluded from synthetic data mutations")
    configuration = default_configuration() if configuration is None else configuration
    if isinstance(configuration, (str, pathlib.Path)):
        path = pathlib.Path(configuration)
        if path.stat().st_size > 160 * 1024 * 1024:
            raise ValueError("Configuration file exceeds 160 MiB")
        with path.open(encoding="utf-8-sig") as handle:
            configuration = json.load(handle)
    if interactive:
        choice = ida_kernwin.ask_buttons("Run automatic suite", "Other input source", "Cancel", 1,
            f"Function Emu {VERSION}\n{analysis.get('name')}\n\nRun concrete inputs inferred from IDB evidence, including supported object profiles.\nChoose Other input source for paused debugger state or JSON inputs.")
        if choice == -1:
            print("[function-emu] Cancelled")
            return None
        if choice == 0:
            source_choice = ida_kernwin.ask_buttons("Paused debugger", "Edit / load JSON", "Cancel", 1,
                "Choose the input source.\n\nPaused debugger requires the process to be suspended at the selected function entry.\nThe emulator reads a private copy; it does not resume or modify the process.")
            if source_choice == -1:
                return None
            if source_choice == 1:
                configuration = default_configuration()
                configuration["mode"] = "snapshot"
            else:
                load_choice = ida_kernwin.ask_buttons("Edit generated case", "Load JSON file", "Cancel", 1,
                                                    "Choose how to supply concrete inputs.")
                if load_choice == -1:
                    return None
                if load_choice == 0:
                    filename = ida_kernwin.ask_file(False, "*.json", "Load Function Emu configuration or replay")
                    if not filename:
                        return None
                    if pathlib.Path(filename).stat().st_size > 160 * 1024 * 1024:
                        raise ValueError("Configuration file exceeds 160 MiB")
                    with open(filename, encoding="utf-8-sig") as handle:
                        configuration = json.load(handle)
                else:
                    generated = build_cases(analysis, 24)
                    baseline = generated["cases"][:1]
                    configuration = default_configuration()
                    configuration["mode"] = "manual"
                    configuration["cases"] = [{"label": c["label"], "plan": c["plan"]} for c in baseline]
                    if not baseline:
                        configuration["cases"] = [{"label": "Explicit inputs", "plan": {"blocks": [], "args": []}}]
                    text = json.dumps(configuration, indent=2)
                    while True:
                        text = ida_kernwin.ask_text(1024 * 1024, text, "Function Emu inputs\nUse named blocks, scalar writes and pointer fixups. All integers may use quoted hex.")
                        if text is None:
                            return None
                        try:
                            configuration = json.loads(text)
                            parsed = parse_configuration(configuration)
                            for case in parsed["cases"]:
                                validate_case_signature(case["plan"], analysis)
                            break
                        except (ValueError, TypeError) as exc:
                            ida_kernwin.warning(str(exc))
    configuration = parse_configuration(configuration)
    showing_wait = False
    try:
        ida_kernwin.show_wait_box("Function Emu: preparing concrete cases...")
        showing_wait = True

        def progress(index, total, case, execution):
            ida_kernwin.replace_wait_box(f"Function Emu: {index}/{total}\n{case['label']}\nCancel stops at the next checked instruction boundary.")
            if execution is not None:
                print_case(case, execution)

        report = run_session(backend, analysis, configuration, progress, ida_kernwin.user_cancelled)
    finally:
        if showing_wait:
            ida_kernwin.hide_wait_box()
    paths = save_session(report, output_directory)
    report["saved_paths"] = paths
    summary = report["summary"]
    print(f"[function-emu] {summary['cases_run']} cases; {summary['returned']} returned; root union {_report_percent(summary['root_union_percent'])}; session {report['session_status']}")
    print(f"[function-emu] Coverage from returned cases only: {_report_percent(summary['root_returned_cases_percent'])}")
    for blocker in report["planning"].get("blockers", []):
        print("[function-emu] Blocked: " + blocker)
    for key, path in paths.items():
        print(f"[function-emu] {key.upper()}: {path}")
    if summary.get("skipped_equivalent_entry_blockers"):
        print(f"[function-emu] Skipped {summary['skipped_equivalent_entry_blockers']} equivalent null entry-callback cases; full plans are retained in the report.")
    if configuration["mode"] == "snapshot":
        print("[function-emu] Captured state was emulated privately; the paused process was not modified.")
    else:
        print("[function-emu] Generated cases are concrete tests; normal return does not prove complete function behavior.")
    return report

"""Small embedded native checks for the one-file distribution."""

def self_test():
    import unittest
    import types
    try:
        import unicorn
    except ImportError:
        print("Unicorn is required for --self-test. Run this with the Python environment used by IDA.")
        return 2

    class Backend:
        entry = 0x140001000

        def __init__(self, encoded, instructions, parameters=(), chains=()):
            self.raw = bytes.fromhex(encoded)
            self.instructions = {
                self.entry + offset: {"address": self.entry + offset, "size": size, "owner": self.entry,
                "mnemonic": mnem, "text": mnem, "environment": False,
                "direct_target": None if target is None else self.entry + target}
                for offset, size, mnem, target in instructions}
            self.parameters = list(parameters)
            self.chains = list(chains)
            self.created = 0
            self.imports = {}

        def instruction(self, ea):
            return self.instructions.get(ea)

        def root_addresses(self):
            return sorted(self.instructions)

        def branch_target(self, ea, read_register, read_memory):
            target = self.instructions[ea]["direct_target"]
            return {"target": target, "symbol": self.imports.get(target), "imported": target in self.imports}

        def local_function(self, ea):
            return ea == self.entry

        def readable(self, ea, size):
            return self.entry <= ea and ea + size <= self.entry + len(self.raw)

        def writable(self, ea, size):
            return False

        def executable(self, ea):
            return ea in self.instructions

        def analysis(self):
            return {"entry": self.entry, "name": "Self-test fixture", "parameters": self.parameters,
                    "signature": {"supported": True, "parameters": self.parameters, "return_kind": "int", "return_size": 8},
                    "root_addresses": self.root_addresses(), "pointer_chains": self.chains,
                    "accesses": [{"index": c["index"], "offset": c["path"][0], "size": 8} for c in self.chains]}

        def prepare_emulator(self):
            self.created += 1
            uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
            uc.mem_map(self.entry, 4096)
            uc.mem_write(self.entry, self.raw)
            next_address = 0x10000000

            def alloc(size):
                nonlocal next_address
                address = next_address
                span = (size + 4095) & ~4095
                uc.mem_map(address, span)
                next_address += span + 4096
                return address

            return types.SimpleNamespace(uc=uc, allocEmuMem=alloc)

    def parameter(index, kind="int", width=8):
        return {"index": index, "name": f"a{index}", "kind": kind, "size_bytes": width}

    def execute(backend, args=(), blocks=(), **limits):
        return run_case(backend, {"args": list(args), "blocks": list(blocks)}, limits,
                        analysis=backend.analysis())

    class EmbeddedTests(unittest.TestCase):
        def arithmetic(self):
            return Backend("4889c84801d0c3", [(0, 3, "mov", None), (3, 3, "add", None), (6, 1, "ret", None)],
                           [parameter(1), parameter(2)])

        def nested(self):
            return Backend("488b4118488b00c3", [(0, 4, "mov", None), (4, 3, "mov", None), (7, 1, "ret", None)],
                           [parameter(1, "pointer")], [{"index": 1, "path": [24], "offset": 0, "size": 8}])

        def test_integer_arguments(self):
            result = execute(self.arithmetic(), [10, 20])
            self.assertEqual(result["status"], "returned")
            self.assertEqual(result["return_value"]["typed"], 30)
            self.assertEqual(result["instructions"]["completed"], 3)

        def test_fifth_argument(self):
            backend = Backend("488b442428c3", [(0, 5, "mov", None), (5, 1, "ret", None)])
            self.assertEqual(execute(backend, [0, 0, 0, 0, 99])["return_value"]["typed"], 99)

        def test_floating_argument_position(self):
            backend = Backend("660f28c1f20f58c1c3", [(0, 4, "movapd", None), (4, 4, "addsd", None), (8, 1, "ret", None)])
            result = execute(backend, [0, {"f64": 1.25}])
            bits = as_int(result["registers_after"]["xmm0"]) & U64_MASK
            self.assertEqual(struct.unpack("<d", bits.to_bytes(8, "little"))[0], 2.5)

        def test_initialized_pointer_graph(self):
            result = execute(self.nested(), [{"ref": "root"}], [
                {"name": "root", "size": 64, "pointers": [{"offset": 24, "target": "child"}]},
                {"name": "child", "size": 8, "writes": [{"offset": 0, "type": "u64", "value": 1234}]}])
            self.assertEqual(result["status"], "returned")
            self.assertEqual(result["return_value"]["typed"], 1234)

        def test_null_nested_pointer_stops(self):
            result = execute(self.nested(), [{"ref": "root"}], [{"name": "root", "size": 64}])
            self.assertFalse(result["normal_return"])
            self.assertEqual(result["instructions"]["completed"], 1)
            self.assertTrue(result["missing_state"]["possible_pointer_sources"])

        def test_generated_graph_is_separate_case(self):
            backend = self.nested()
            suite = build_cases(backend.analysis())
            self.assertGreaterEqual(len(suite["cases"]), 2)
            statuses = {run_case(backend, c["plan"], analysis=backend.analysis())["status"] for c in suite["cases"]}
            self.assertIn("returned", statuses)
            self.assertGreater(len(statuses), 1)

        def test_uninitialized_stack_stops(self):
            backend = Backend("488b442408c3", [(0, 5, "mov", None), (5, 1, "ret", None)])
            result = execute(backend)
            self.assertEqual(result["status"], "uninitialized_stack_read")
            self.assertEqual(result["instructions"]["completed"], 0)

        def test_readonly_and_bounds_stop(self):
            backend = Backend("c60141c3", [(0, 3, "mov", None), (3, 1, "ret", None)])
            result = execute(backend, [{"ref": "out"}], [{"name": "out", "size": 8, "readonly": True}])
            self.assertEqual(result["status"], "buffer_access_violation")
            self.assertEqual(result["instructions"]["completed"], 0)

        def test_instruction_budget(self):
            backend = Backend("ebfe", [(0, 2, "jmp", 0)])
            result = execute(backend, max_instructions=16)
            self.assertEqual(result["status"], "instruction_limit")
            self.assertEqual(result["instructions"]["completed"], 16)

        def test_concrete_cases_cover_both_branches(self):
            backend = Backend("83f9017506b811000000c331c0c3", [
                (0, 3, "cmp", None), (3, 2, "jne", 11), (5, 5, "mov", None),
                (10, 1, "ret", None), (11, 2, "xor", None), (13, 1, "ret", None)], [parameter(1, width=4)])
            report = run_session(backend, backend.analysis(), {"mode": "auto", "max_cases": 12})
            self.assertEqual(report["summary"]["root_union_percent"], 100.0)
            self.assertEqual({c["execution"]["return_value"]["typed"] for c in report["cases"]}, {0, 17})
            self.assertEqual(backend.created, report["summary"]["cases_run"])

        def test_unknown_signature_blocks_auto(self):
            suite = build_cases({"signature": None, "parameters": []})
            self.assertEqual(suite["cases"], [])
            self.assertTrue(suite["blockers"])

        def test_invalid_graph_and_limits_are_rejected(self):
            with self.assertRaises(ValueError):
                normalize_plan({"blocks": [{"name": "root", "size": 8, "pointers": [{"offset": 0, "target": "missing"}]}], "args": []})
            with self.assertRaises(ValueError):
                Limits.parse(Limits(max_instructions=0))

        def tail_import(self, name):
            backend = Backend("e9fb4f0000", [(0, 5, "jmp", 0x5000)])
            backend.imports[backend.entry + 0x5000] = name
            return backend

        def test_malloc_import_tail_return_preserves_undefinedness(self):
            result = execute(self.tail_import("malloc"), [16])
            self.assertEqual(result["status"], "returned")
            heap = result["heap"]["allocations"][0]
            self.assertEqual(heap["size"], 16)
            self.assertEqual(heap["initialized_bytes"], 0)
            self.assertTrue(heap["live"])

        def test_calloc_import_zero_initializes(self):
            result = execute(self.tail_import("calloc"), [4, 4])
            self.assertEqual(result["status"], "returned")
            heap = result["heap"]["allocations"][0]
            self.assertEqual(heap["after_hex"], "00" * 16)
            self.assertEqual(heap["initialized_bytes"], 16)

        def test_free_import_ends_owned_allocation_lifetime(self):
            result = execute(self.tail_import("free"), [{"ref": "owned"}],
                             [{"name": "owned", "size": 16, "storage": "heap"}])
            self.assertEqual(result["status"], "returned")
            self.assertFalse(result["heap"]["allocations"][0]["live"])
            self.assertEqual(result["heap"]["live_bytes"], 0)

        def test_native_write_defines_malloc_memory(self):
            backend = Backend("4883ec28b908000000e8f24f000048c70011000000488b004883c428c3", [
                (0, 4, "sub", None), (4, 5, "mov", None), (9, 5, "call", 0x5000),
                (14, 7, "mov", None), (21, 3, "mov", None), (24, 4, "add", None), (28, 1, "ret", None)])
            backend.imports[backend.entry + 0x5000] = "malloc"
            result = execute(backend)
            self.assertEqual(result["status"], "returned")
            self.assertEqual(result["return_value"]["typed"], 17)
            self.assertEqual(result["heap"]["allocations"][0]["initialized_bytes"], 8)

    print(f"Function Emu {VERSION}: native self-check using Unicorn {unicorn.__version__}")
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(EmbeddedTests))
    self_test.last_result = {"run": result.testsRun, "failures": len(result.failures),
                             "errors": len(result.errors), "skipped": len(result.skipped)}
    return 0 if result.wasSuccessful() else 1

if __name__ == "__main__":
    if "--self-test" in sys.argv:
        raise SystemExit(self_test())
    else:
        try:
            run_at(interactive=True)
        except ImportError as exc:
            print(f"[function-emu] Missing dependency: {exc}. Run in IDA with Flare-Emu and Unicorn installed, or use --self-test outside IDA.")
        except Exception:
            traceback.print_exc()
            print("[function-emu] The tool stopped with an error; no successful emulation is claimed.")