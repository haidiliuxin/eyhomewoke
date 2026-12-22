"""从仓库根目录执行 python -m tests.benchmark_rules；仅使用临时状态与无害标记。"""
import ctypes
import gc
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from statistics import median
from time import perf_counter

from engine import Scanner, load_rules
from rule_manager import RuleService


def peak_mib() -> float:
    """当前测试进程自启动以来的峰值工作集，含解释器和依赖。"""
    if sys.platform != "win32":
        import resource
        scale = 1024**2 if sys.platform == "darwin" else 1024
        return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / scale, 2)

    class Counters(ctypes.Structure):
        _fields_ = [("cb", ctypes.c_uint32), ("faults", ctypes.c_uint32),
                    ("peak", ctypes.c_size_t), ("rest", ctypes.c_size_t * 7)]

    memory = Counters()
    memory.cb = ctypes.sizeof(memory)
    current = ctypes.windll.kernel32.GetCurrentProcess
    current.restype = ctypes.c_void_p
    if not ctypes.windll.psapi.GetProcessMemoryInfo(
        ctypes.c_void_p(current()), ctypes.byref(memory), memory.cb
    ):
        raise ctypes.WinError()
    return round(memory.peak / 2**20, 2)


def measure(action, repeat: int = 3) -> list[float]:
    times = []
    for _ in range(repeat):
        gc.collect()
        start = perf_counter()
        result = action()
        times.append(round((perf_counter() - start) * 1000, 2))
        del result
    return times


def profile_run(directory: Path) -> dict:
    service = RuleService(directory)
    # 测量首次调用在内的三次加载，不计入生成目录的时间。
    state = json.loads((directory / "state.json").read_bytes())
    pack = directory / state["active"]["version"]
    raw = measure(lambda: load_rules(pack))
    verified = measure(service.load_verified_pack)
    loaded = service.load_verified_pack()
    assert not loaded.rules.warnings
    with tempfile.TemporaryDirectory() as temp:
        target = Path(temp) / "text.txt"
        target.write_bytes(b"MZ WinVMX32 vmx32to64.exe VideoDriver "
                           b"AMZN_SEARCH BANNER_LOAD CB_FSI_ANSWER CB_FSI_BLIND_NO_URL CB_FSI_BREAK")
        rows = []
        Scanner(loaded.rules).run(target, rows.append)
    annotated = loaded.annotate_result(rows[0])
    hits = {r["engine_id"]: r["rule_id"] for r in annotated["rule_hits"]}
    return dict(profile=loaded.info.profile, version=loaded.info.version,
                count=len(loaded.info.rule_ids), files=len(list(pack.glob("*.yar"))),
                raw=raw, verified=verified, raw_median=median(raw),
                verified_median=median(verified), peak_mib=peak_mib(), hits=hits)


def benchmark() -> dict:
    profiles = []
    with tempfile.TemporaryDirectory() as temp:
        for name in ["public_only", "custom_only", "public_and_custom"]:
            directory = Path(temp).resolve() / name
            service = RuleService(directory)
            service.build_rule_pack(name)
            output = subprocess.check_output([sys.executable, "-B", "-m", "tests.benchmark_rules",
                                              str(directory)])
            profiles.append(json.loads(output))
        stats = RuleService(directory)
        cold = measure(stats.get_statistics, 1)
        warm = measure(stats.get_statistics, 5)
        query = measure(lambda: stats.get_rule("custom:Lab03_01"), 5)
    return dict(profiles=profiles, cold_ms=cold, warm_ms=warm, query_ms=query)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        print(json.dumps(benchmark(), indent=2))
    else:
        print(json.dumps(profile_run(Path(sys.argv[1]))))
