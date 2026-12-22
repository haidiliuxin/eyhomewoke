import argparse

from . import RuleService

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="发布 YARA 规则包并打印可直接加载的目录")
    parser.add_argument("profile", nargs="?", default="public_and_custom")
    parser.add_argument("--state-dir", help="独立状态与版本目录，默认使用项目 .rule-data")
    args = parser.parse_args()
    try:
        print(RuleService(state_dir=args.state_dir).build_rule_pack(args.profile).path)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
