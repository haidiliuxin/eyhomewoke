import argparse
import json
import sys

import yara

from engine import Scanner, load_rules


def main():
    parser = argparse.ArgumentParser(description="静态扫描文件或目录")
    parser.add_argument("target")
    parser.add_argument("--rules", required=True)
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()
    try:
        scanner = Scanner(load_rules(args.rules), args.timeout)
    except (ValueError, OSError, yara.Error) as exc:
        parser.error(str(exc))
    summary = scanner.run(args.target, lambda row: print(json.dumps(row), flush=True))
    print(json.dumps(summary), file=sys.stderr)


if __name__ == "__main__":
    main()
