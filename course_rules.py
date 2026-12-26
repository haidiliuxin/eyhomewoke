"""Opt-in course capability rules; never use sample identities."""
import hashlib
from pathlib import Path

from rule_manager import RuleService
from rule_manager.validation import inspect_yara, read_import

SOURCE = Path(__file__).resolve().parent / "experimental/course/capabilities.yar"


def _enable(service, path):
    _, text = read_import(path)
    names, _, _ = inspect_yara(text)
    ids = {"local:" + name for name in names}
    result = service.import_rules(path)
    if result.compile_errors:
        raise ValueError(result.compile_errors)
    # Verify rule source integrity, not the files being scanned.
    digest = hashlib.sha256(text.encode()).hexdigest()
    if set(result.added_rule_ids or result.duplicate_rule_ids) != ids or any(
        service.get_source(key)["sha256"] != digest for key in ids
    ):
        raise ValueError("Conflicting local course rules; review imports first")
    service.set_rules_enabled(sorted(ids), True)



def publish(service, path=SOURCE, *, exercises=False):
    _enable(service, path)
    extra = path.with_name("exercises.yar")
    if exercises:
        _enable(service, extra)
    else:
        names = inspect_yara(read_import(extra)[1])[0]
        ids = {"local:" + name for name in names}
        active = [r.rule_id for r in service.list_rules() if r.rule_id in ids]
        if active:
            service.set_rules_enabled(active, False)
    return service.build_rule_pack("with_imports")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--exercises", action="store_true", help="include textbook-only regression rules")
    info = publish(RuleService(), exercises=parser.parse_args().exercises)
    print(info.version, len(info.rule_ids))
