import argparse
import json
import sys

import yara

from engine import Scanner, load_rules


def main():
    if len(sys.argv) == 1 or sys.argv[1:] in (["--gui"], ["--dashboard"]):
        from pathlib import Path
        from ui.app import run_ui
        from ui.real_backend import build_real_services

        root = Path(__file__).resolve().parent
        services = build_real_services(root / "history.sqlite", code_version="0.2.0")
        rules = services[1]
        if not (root / ".rule-data" / "state.json").exists():
            rules.build_rule_pack("public_and_custom")
        return run_ui(*services)

    parser = argparse.ArgumentParser(description="静态扫描文件或目录")
    parser.add_argument("target")
    parser.add_argument("--rules", required=True)
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--model", help="Optional PE-v1 JSON")
    args = parser.parse_args()
    try:
        scanner = Scanner(load_rules(args.rules), args.timeout)
        if args.model:
            from engine.pe_model import Model
            scanner.model = Model(args.model)
    except (ValueError, OSError, yara.Error) as exc:
        parser.error(str(exc))
    summary = scanner.run(args.target, lambda row: print(json.dumps(row), flush=True))
    print(json.dumps(summary), file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
