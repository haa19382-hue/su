#!/usr/bin/env python3
"""
WebKit JavaScriptCore Fuzzer Agent
Targets:
  1. DFGObjectAllocationSinkingPhase - Butterfly/Array UAF
  2. DFGSpeculativeJIT - TypedArray OOB Write
  3. DFGGraph - Register Count Integer Overflow (bug 173852)
  4. FTLLowerDFGToB3 - DataView Resizable Patchpoint

Linux only (GTK/WPE). No macOS/Obj-C paths.
"""

import os
import sys
import time
import random
import signal
import hashlib
import logging
import argparse
import tempfile
import subprocess
from pathlib import Path
from datetime import datetime

# ─── Configuration ────────────────────────────────────────────────────────────

JSC_BINARY   = os.environ.get("JSC_BINARY",   "./WebKitBuild/Release/bin/jsc")
TIMEOUT_SEC  = int(os.environ.get("FUZZ_TIMEOUT",  "10"))
MAX_ITERS    = int(os.environ.get("FUZZ_ITERS",    "0"))   # 0 = unlimited
CORPUS_DIR   = os.environ.get("FUZZ_CORPUS",   "./corpus")
CRASHES_DIR  = os.environ.get("FUZZ_CRASHES",  "./crashes")
TG_TOKEN     = os.environ.get("TG_BOT_TOKEN",  "")
TG_CHAT_ID   = os.environ.get("TG_CHAT_ID",    "")

# ASan environment — must be set before subprocess launch
ASAN_ENV = {
    "ASAN_OPTIONS": (
        "detect_leaks=0:"
        "abort_on_error=1:"
        "symbolize=1:"
        "detect_use_after_free=1:"
        "detect_stack_use_after_return=1:"
        "check_initialization_order=1:"
        "strict_init_order=1:"
        "alloc_dealloc_mismatch=1:"
        "new_delete_type_mismatch=1:"
        "detect_odr_violation=1:"
        "print_stats=0"
    ),
    "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
    "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS": "1",
    "JSC_useArrayAllocationSinking": "true",
    "JSC_useDFGJIT": "true",
    "JSC_useFTLJIT": "true",
    "JSC_thresholdForJITAfterWarmUp": "10",
    "JSC_thresholdForOptimizeAfterWarmUp": "100",
}

# ─── Logging ──────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("fuzzer.log"),
    ],
)
log = logging.getLogger("wk-fuzz")

# ─── Crash detection signals ──────────────────────────────────────────────────

CRASH_SIGNALS = {
    -signal.SIGSEGV:  "SIGSEGV",
    -signal.SIGABRT:  "SIGABRT",
    -signal.SIGBUS:   "SIGBUS",
    -signal.SIGILL:   "SIGILL",
    -signal.SIGFPE:   "SIGFPE",
    -signal.SIGTRAP:  "SIGTRAP",
}

CRASH_STRINGS = [
    # ASan
    "AddressSanitizer",
    "heap-use-after-free",
    "heap-buffer-overflow",
    "stack-buffer-overflow",
    "stack-use-after-return",
    "use-after-poison",
    "SUMMARY: AddressSanitizer",
    # UBSan
    "runtime error:",
    "UndefinedBehaviorSanitizer",
    # JSC assertions
    "ASSERTION FAILED",
    "RELEASE_ASSERT",
    "DFG ASSERTION",
    "WTFCrash",
    # OS
    "Segmentation fault",
    "Illegal instruction",
    "Bus error",
]

# ─── JS Test Templates ────────────────────────────────────────────────────────

# Target 1: Butterfly/Array UAF via DFGObjectAllocationSinkingPhase
TEMPLATES_UAF_BUTTERFLY = [
    # Basic pattern: array dies at block tail → sink candidate
    """
(function() {
    "use strict";
    function triggerSink(arr) {
        let sum = 0;
        for (let i = 0; i < arr.length; i++) {
            sum += arr[i] | 0;
        }
        if (sum > 0) {
            return arr[0];  // read after potential sink
        }
        return sum;
    }
    let a = [{SIZE}];
    for (let i = 0; i < {WARMUP}; i++) triggerSink(a);
    gc();
    triggerSink(a);
})();
""",
    # Cycle: array stored in another object's field
    """
(function() {
    "use strict";
    function makeAndSink() {
        let arr = new Array({SIZE}).fill(0);
        let obj = { data: arr };
        let sum = 0;
        for (let i = 0; i < arr.length; i++) sum += arr[i];
        return obj.data[0];
    }
    for (let i = 0; i < {WARMUP}; i++) makeAndSink();
    gc();
    makeAndSink();
})();
""",
    # Contiguous double array sink
    """
(function() {
    "use strict";
    function sinkDouble() {
        let arr = [{DOUBLES}];
        let result = 0.0;
        for (let i = 0; i < arr.length; i++) {
            result += arr[i];
        }
        if (result > 0) return arr[0];
        return result;
    }
    for (let i = 0; i < {WARMUP}; i++) sinkDouble();
    gc();
    return sinkDouble();
})();
""",
    # PhantomNewArrayWithButterfly + GetButterfly
    """
(function() {
    "use strict";
    function butterflyEscape() {
        let arr = new Array({SIZE});
        for (let i = 0; i < {SIZE}; i++) arr[i] = i * 2;
        let len = arr.length;
        gc();
        return arr[len - 1];
    }
    for (let i = 0; i < {WARMUP}; i++) butterflyEscape();
    gc();
    butterflyEscape();
})();
""",
]

# Target 2: TypedArray OOB Write via DFGSpeculativeJIT
TEMPLATES_TYPEDARRAY_OOB = [
    # Train JIT on non-resizable, then try OOB
    """
(function() {
    "use strict";
    function writeTA(ta, idx, val) {
        ta[idx] = val;
        return ta[idx];
    }
    let normal = new {TATYPE}({SIZE});
    for (let i = 0; i < {WARMUP}; i++) writeTA(normal, {IDX}, {VAL});
    // Now try with index near boundary
    let small = new {TATYPE}({SMALL});
    for (let i = 0; i < 100; i++) writeTA(small, {IDX2}, {VAL});
})();
""",
    # PutByValDirectResolved speculation
    """
(function() {
    "use strict";
    function putResolved(ta, i) {
        ta[i] = 0xdeadbeef;
    }
    let ta = new Int32Array({SIZE});
    for (let i = 0; i < {WARMUP}; i++) putResolved(ta, i % {SIZE});
    // speculation: isInBounds, isNeverResizable
    gc();
    putResolved(ta, {OOBIDX});
})();
""",
    # Float64Array OOB
    """
(function() {
    "use strict";
    function floatOOB(ta, idx) {
        ta[idx] = 1.1;
        return ta[idx];
    }
    let fa = new Float64Array({SIZE});
    for (let i = 0; i < {WARMUP}; i++) floatOOB(fa, i % {SIZE});
    gc();
    floatOOB(fa, {OOBIDX});
})();
""",
    # Uint8Array with boundary index
    """
(function() {
    "use strict";
    let buf = new ArrayBuffer({SIZE});
    let u8 = new Uint8Array(buf);
    function write(ta, i) { ta[i] = 0xff; }
    for (let i = 0; i < {WARMUP}; i++) write(u8, i % {SIZE});
    write(u8, {SIZE} + {DELTA});
})();
""",
]

# Target 3: Register Count Overflow (DFGGraph bug 173852)
TEMPLATES_REGISTER_OVERFLOW = [
    # Deep inlining + many locals
    """
(function() {
    "use strict";
    function innermost() {{ return 42; }}
    {INNER_CHAIN}
    function outer() {{
        {LOCALS}
        return chain0() + v0;
    }}
    for (let i = 0; i < {WARMUP}; i++) outer();
})();
""",
    # Many parameters + deep recursion hint
    """
(function() {
    "use strict";
    function manyParams({PARAMS}) {{
        let sum = 0;
        {PARAM_SUM}
        return sum;
    }}
    for (let i = 0; i < {WARMUP}; i++) {{
        manyParams({PARAM_VALS});
    }}
})();
""",
]

# Target 4: DataView Resizable Patchpoint (FTLLowerDFGToB3)
TEMPLATES_DATAVIEW_RAB = [
    # ResizableArrayBuffer + DataView reads under FTL
    """
(function() {
    "use strict";
    if (typeof ArrayBuffer.prototype.resize !== 'function') return;
    let rab = new ArrayBuffer({SIZE}, {{ maxByteLength: {MAXSIZE} }});
    let dv = new DataView(rab);
    function readDV(view, off) {{
        return view.getInt32(off, true);
    }}
    for (let i = 0; i < {WARMUP}; i++) readDV(dv, 0);
    // Resize during FTL-compiled path
    rab.resize({NEWSIZE});
    try {{ readDV(dv, {OOBOFF}); }} catch(e) {{}}
})();
""",
    # Grow + shrink race
    """
(function() {
    "use strict";
    if (typeof ArrayBuffer.prototype.resize !== 'function') return;
    let rab = new ArrayBuffer({SIZE}, {{ maxByteLength: {MAXSIZE} }});
    let dv = new DataView(rab);
    function readWrite(view, off) {{
        view.setFloat64(off, 3.14, true);
        return view.getFloat64(off, true);
    }}
    for (let i = 0; i < {WARMUP}; i++) readWrite(dv, 0);
    rab.resize(0);
    try {{ readWrite(dv, 8); }} catch(e) {{}}
    rab.resize({SIZE});
    readWrite(dv, 0);
})();
""",
]

# ─── Template Instantiation ───────────────────────────────────────────────────

def rand_warmup():
    """Return a warmup count that reliably triggers DFG or FTL."""
    return random.choice([100, 500, 1000, 5000, 10000, 50000])

def rand_size(lo=4, hi=128):
    return random.randint(lo, hi)

def rand_doubles(n):
    return ", ".join(str(round(random.uniform(-1e6, 1e6), 3)) for _ in range(n))

def rand_tatype():
    return random.choice([
        "Int8Array", "Uint8Array", "Int16Array", "Uint16Array",
        "Int32Array", "Uint32Array", "Float32Array", "Float64Array",
        "BigInt64Array", "BigUint64Array",
    ])

def build_inner_chain(depth=8):
    """Build a chain of inline functions for register overflow."""
    lines = []
    for i in range(depth - 1, 0, -1):
        lines.append(f"    function chain{i}() {{ return chain{i+1 if i < depth-1 else 'innermost'}(); }}")
    return "\n".join(lines)

def build_locals(n=30):
    decls = ", ".join(f"v{i}" for i in range(n))
    inits = "\n        ".join(f"v{i} = {i};" for i in range(n))
    return f"let {decls};\n        {inits}"

def build_params(n=20):
    params = ", ".join(f"p{i}" for i in range(n))
    sumlines = "\n        ".join(f"sum += p{i};" for i in range(n))
    vals = ", ".join(str(random.randint(0, 100)) for _ in range(n))
    return params, sumlines, vals

def instantiate(template, **overrides):
    """Fill in template placeholders with random or provided values."""
    size    = overrides.get("SIZE",    rand_size(4, 64))
    warmup  = overrides.get("WARMUP",  rand_warmup())
    tatype  = overrides.get("TATYPE",  rand_tatype())
    idx     = overrides.get("IDX",     random.randint(0, max(0, size - 1)))
    val     = overrides.get("VAL",     random.randint(0, 0xFFFF))
    small   = overrides.get("SMALL",   random.randint(1, 8))
    idx2    = overrides.get("IDX2",    random.randint(0, max(0, small - 1)))
    oobidx  = overrides.get("OOBIDX",  size + random.randint(1, 100))
    delta   = overrides.get("DELTA",   random.randint(1, 50))
    doubles = overrides.get("DOUBLES", rand_doubles(rand_size(2, 8)))
    maxsize = overrides.get("MAXSIZE", size * 4)
    newsize = overrides.get("NEWSIZE", 0)
    ooboff  = overrides.get("OOBOFF",  size + random.randint(0, 32))

    depth   = random.randint(4, 12)
    inner_chain = build_inner_chain(depth)
    locals_ = build_locals(random.randint(10, 50))
    params, param_sum, param_vals = build_params(random.randint(8, 24))

    return (template
        .replace("{SIZE}",         str(size))
        .replace("{WARMUP}",       str(warmup))
        .replace("{TATYPE}",       tatype)
        .replace("{IDX}",          str(idx))
        .replace("{IDX2}",         str(idx2))
        .replace("{VAL}",          str(val))
        .replace("{SMALL}",        str(small))
        .replace("{OOBIDX}",       str(oobidx))
        .replace("{DELTA}",        str(delta))
        .replace("{DOUBLES}",      doubles)
        .replace("{MAXSIZE}",      str(maxsize))
        .replace("{NEWSIZE}",      str(newsize))
        .replace("{OOBOFF}",       str(ooboff))
        .replace("{INNER_CHAIN}",  inner_chain)
        .replace("{LOCALS}",       locals_)
        .replace("{PARAMS}",       params)
        .replace("{PARAM_SUM}",    param_sum)
        .replace("{PARAM_VALS}",   param_vals)
    )

# Map target names to their template lists
ALL_TARGETS = {
    "uaf_butterfly":    TEMPLATES_UAF_BUTTERFLY,
    "typedarray_oob":   TEMPLATES_TYPEDARRAY_OOB,
    "register_overflow":TEMPLATES_REGISTER_OVERFLOW,
    "dataview_rab":     TEMPLATES_DATAVIEW_RAB,
}

def pick_testcase(corpus_dir: Path):
    """
    80% chance: mutate a file from corpus.
    20% chance: generate fresh from template.
    """
    corpus_files = list(corpus_dir.glob("*.js")) if corpus_dir.exists() else []
    if corpus_files and random.random() < 0.80:
        src = random.choice(corpus_files).read_text(errors="replace")
        return mutate(src)
    # Generate from template
    target = random.choice(list(ALL_TARGETS.keys()))
    tmpl   = random.choice(ALL_TARGETS[target])
    return instantiate(tmpl), target

def mutate(src: str) -> tuple:
    """Apply simple mutations to an existing JS test case."""
    mutations = [
        lambda s: s.replace("10000", str(rand_warmup())),
        lambda s: s.replace("100",   str(rand_size(10, 200))),
        lambda s: s.replace("Int32Array", rand_tatype()),
        lambda s: s + "\ngc();\n",
        lambda s: s + f"\nfor(let __i=0;__i<{rand_size(1,5)};__i++) gc();\n",
        lambda s: s.replace("0xdeadbeef", hex(random.randint(0, 0xFFFFFFFF))),
        lambda s: "\"use strict\";\n" + s if "use strict" not in s else s,
        # Splice in an extra gc() before a random line
        lambda s: _insert_gc(s),
    ]
    m = random.choice(mutations)
    return m(src), "mutated"

def _insert_gc(src: str) -> str:
    lines = src.splitlines()
    if len(lines) < 3:
        return src + "\ngc();\n"
    pos = random.randint(1, len(lines) - 1)
    lines.insert(pos, "gc();")
    return "\n".join(lines)

# ─── Runner ───────────────────────────────────────────────────────────────────

def run_jsc(js_code: str, jsc_binary: str, timeout: int) -> dict:
    """
    Execute JSC with ASan environment.
    Returns dict with keys: returncode, stdout, stderr, crashed, crash_type, timed_out
    """
    env = {**os.environ, **ASAN_ENV}

    with tempfile.NamedTemporaryFile(suffix=".js", mode="w",
                                     delete=False, encoding="utf-8") as f:
        f.write(js_code)
        tmp_path = f.name

    try:
        proc = subprocess.run(
            [jsc_binary, tmp_path],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        combined = stdout + stderr

        crashed   = False
        crash_type = ""

        # Check return code
        if proc.returncode in CRASH_SIGNALS:
            crashed    = True
            crash_type = CRASH_SIGNALS[proc.returncode]

        # Check output for ASan/assertion strings
        if not crashed:
            for marker in CRASH_STRINGS:
                if marker in combined:
                    crashed    = True
                    crash_type = marker[:40]
                    break

        return {
            "returncode": proc.returncode,
            "stdout":     stdout,
            "stderr":     stderr,
            "crashed":    crashed,
            "crash_type": crash_type,
            "timed_out":  False,
        }

    except subprocess.TimeoutExpired:
        return {
            "returncode": -1,
            "stdout":     "",
            "stderr":     "",
            "crashed":    False,
            "crash_type": "",
            "timed_out":  True,
        }
    except FileNotFoundError:
        log.error(f"JSC binary not found: {jsc_binary}")
        sys.exit(1)
    finally:
        os.unlink(tmp_path)

# ─── Crash Handling ───────────────────────────────────────────────────────────

def save_crash(js_code: str, result: dict, crashes_dir: Path, target: str) -> Path:
    """Deduplicate and save a crashing test case."""
    crashes_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(js_code.encode()).hexdigest()[:12]
    ts     = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    name   = f"crash_{target}_{ts}_{digest}.js"
    path   = crashes_dir / name

    header = (
        f"// Crash type : {result['crash_type']}\n"
        f"// Return code: {result['returncode']}\n"
        f"// Target     : {target}\n"
        f"// Timestamp  : {ts}\n\n"
    )
    path.write_text(header + js_code, encoding="utf-8")
    log.warning(f"💥 CRASH saved → {path}")
    return path

_seen_crashes: set = set()

def is_duplicate_crash(js_code: str) -> bool:
    digest = hashlib.sha256(js_code.encode()).hexdigest()
    if digest in _seen_crashes:
        return True
    _seen_crashes.add(digest)
    return False

# ─── Telegram Notification ────────────────────────────────────────────────────

def send_telegram(token: str, chat_id: str, message: str, filepath: Path = None):
    """Send a crash notification via Telegram using only requests."""
    if not token or not chat_id:
        return
    try:
        import requests  # noqa: PLC0415
        url = f"https://api.telegram.org/bot{token}"
        requests.post(
            f"{url}/sendMessage",
            data={"chat_id": chat_id, "text": message[:4096], "parse_mode": "Markdown"},
            timeout=15,
        )
        if filepath and filepath.exists():
            with open(filepath, "rb") as fh:
                requests.post(
                    f"{url}/sendDocument",
                    data={"chat_id": chat_id},
                    files={"document": (filepath.name, fh)},
                    timeout=30,
                )
    except Exception as exc:
        log.warning(f"Telegram send failed: {exc}")

# ─── Stats ────────────────────────────────────────────────────────────────────

class Stats:
    def __init__(self):
        self.total     = 0
        self.crashes   = 0
        self.timeouts  = 0
        self.start     = time.monotonic()
        self.by_target = {t: {"runs": 0, "crashes": 0} for t in ALL_TARGETS}

    def record(self, target: str, crashed: bool, timed_out: bool):
        self.total += 1
        if crashed:    self.crashes  += 1
        if timed_out:  self.timeouts += 1
        t = self.by_target.get(target, self.by_target.get("mutated",
            {"runs": 0, "crashes": 0}))
        t["runs"]    += 1
        t["crashes"] += int(crashed)

    def report(self):
        elapsed = time.monotonic() - self.start
        rate    = self.total / elapsed if elapsed > 0 else 0
        log.info(
            f"[Stats] total={self.total} crashes={self.crashes} "
            f"timeouts={self.timeouts} rate={rate:.1f}/s elapsed={elapsed:.0f}s"
        )
        for name, counts in self.by_target.items():
            log.info(f"  {name}: runs={counts['runs']} crashes={counts['crashes']}")

# ─── Corpus seeding ───────────────────────────────────────────────────────────

SEED_CASES = {
    "uaf_butterfly": """
(function() {
    "use strict";
    function f(a) {
        let s = 0;
        for (let i = 0; i < a.length; i++) s += a[i] | 0;
        if (s > 0) return a[0];
        return s;
    }
    let a = [1, 2, 3];
    for (let i = 0; i < 10000; i++) f(a);
    gc();
    f(a);
})();
""",
    "typedarray_oob": """
(function() {
    "use strict";
    function w(ta, i, v) { ta[i] = v; return ta[i]; }
    let t = new Int32Array(16);
    for (let i = 0; i < 10000; i++) w(t, i % 16, i);
    gc();
    w(t, 17, 0xdeadbeef);
})();
""",
    "register_overflow": """
(function() {
    "use strict";
    function g() { return 1; }
    function f() {
        let a,b,c,d,e,f2,g2,h,j,k;
        a=1;b=2;c=3;d=4;e=5;f2=6;g2=7;h=8;j=9;k=10;
        return g()+a+b+c+d+e+f2+g2+h+j+k;
    }
    for (let i = 0; i < 10000; i++) f();
})();
""",
    "dataview_rab": """
(function() {
    "use strict";
    if (typeof ArrayBuffer.prototype.resize !== 'function') return;
    let rab = new ArrayBuffer(64, { maxByteLength: 256 });
    let dv  = new DataView(rab);
    function r(v, o) { return v.getInt32(o, true); }
    for (let i = 0; i < 10000; i++) r(dv, 0);
    rab.resize(0);
    try { r(dv, 4); } catch(e) {}
})();
""",
}

def seed_corpus(corpus_dir: Path):
    corpus_dir.mkdir(parents=True, exist_ok=True)
    for name, code in SEED_CASES.items():
        p = corpus_dir / f"seed_{name}.js"
        if not p.exists():
            p.write_text(code, encoding="utf-8")
    log.info(f"Corpus seeded with {len(SEED_CASES)} cases in {corpus_dir}")

# ─── Main Loop ────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="WebKit JSC Fuzzer Agent")
    parser.add_argument("--jsc",       default=JSC_BINARY, help="Path to jsc binary")
    parser.add_argument("--timeout",   type=int, default=TIMEOUT_SEC)
    parser.add_argument("--iters",     type=int, default=MAX_ITERS,
                        help="Max iterations (0=unlimited)")
    parser.add_argument("--corpus",    default=CORPUS_DIR)
    parser.add_argument("--crashes",   default=CRASHES_DIR)
    parser.add_argument("--tg-token",  default=TG_TOKEN)
    parser.add_argument("--tg-chat",   default=TG_CHAT_ID)
    parser.add_argument("--seed-only", action="store_true",
                        help="Only seed corpus then exit")
    args = parser.parse_args()

    corpus_dir  = Path(args.corpus)
    crashes_dir = Path(args.crashes)

    seed_corpus(corpus_dir)
    if args.seed_only:
        return

    if not Path(args.jsc).exists():
        log.error(f"JSC binary not found: {args.jsc}")
        log.error("Build with: Tools/Scripts/build-webkit --jsc-only --release")
        sys.exit(1)

    stats   = Stats()
    iters   = 0
    log_int = 100   # log stats every N iterations

    log.info(f"Starting fuzzer: jsc={args.jsc} timeout={args.timeout}s")
    log.info(f"Targets: {', '.join(ALL_TARGETS.keys())}")

    try:
        while True:
            if args.iters > 0 and iters >= args.iters:
                break

            # Generate or mutate test case
            try:
                js_code, target = pick_testcase(corpus_dir)
            except Exception as exc:
                log.debug(f"Testcase generation error: {exc}")
                continue

            # Run JSC
            result = run_jsc(js_code, args.jsc, args.timeout)
            stats.record(target, result["crashed"], result["timed_out"])

            if result["crashed"] and not is_duplicate_crash(js_code):
                crash_path = save_crash(js_code, result, crashes_dir, target)
                msg = (
                    f"🚨 *WebKit JSC Crash*\n"
                    f"Target: `{target}`\n"
                    f"Type: `{result['crash_type']}`\n"
                    f"RetCode: `{result['returncode']}`\n"
                    f"File: `{crash_path.name}`"
                )
                send_telegram(args.tg_token, args.tg_chat, msg, crash_path)

                # Add crashing input to corpus for further mutation
                corpus_dir.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256(js_code.encode()).hexdigest()[:8]
                (corpus_dir / f"crash_input_{digest}.js").write_text(
                    js_code, encoding="utf-8"
                )

            iters += 1
            if iters % log_int == 0:
                stats.report()

    except KeyboardInterrupt:
        log.info("Interrupted by user.")
    finally:
        stats.report()
        log.info(f"Total crashes: {stats.crashes}")


if __name__ == "__main__":
    main()
