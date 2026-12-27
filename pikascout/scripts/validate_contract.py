"""S1 v0.1 离线契约校验与确定性短卡。"""
import argparse
from dataclasses import dataclass
from datetime import datetime
import json
import math
from pathlib import Path
import re


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("重复 JSON 键")
        result[key] = value
    return result


def _reject_constant(token):
    raise ValueError("禁止非有限数值")


def _float(token):
    value = float(token)
    if not math.isfinite(value):
        _reject_constant(token)
    return value


def strict_loads(raw):
    return json.loads(raw, object_pairs_hook=_object, parse_constant=_reject_constant,
                      parse_float=_float)


def read_json(path):
    return strict_loads(path.read_text(encoding="utf-8-sig"))


def _schema_path():
    bundled = Path(__file__).resolve().parents[1] / "references/schema.json"
    if bundled.is_file():
        return bundled
    return Path(__file__).resolve().parents[3] / "contracts/v0.1/schema.json"


SCHEMA = read_json(_schema_path())
FIELDS = SCHEMA["models"] | SCHEMA["records"]
RULES = SCHEMA["invariants"]


@dataclass(frozen=True)
class Violation:
    rule_id: str
    path: str
    message: str


def _time(value):
    if not isinstance(value, str):
        return False
    try:
        return datetime.fromisoformat(value).tzinfo is not None
    except ValueError:
        return False


def _text(value):
    return isinstance(value, str) and bool(value.strip())


TYPES = {"text": _text, "time": _time, "bool": lambda x: type(x) is bool,
         "uint": lambda x: type(x) is int and x >= 0}


def _validate(value, kind, path, forward, errors):
    """返回只含契约字段的副本，避免扩展字段参与规则判断。"""
    if kind.endswith("?"):
        return None if value is None else _validate(value, kind[:-1], path, forward, errors)
    if kind.endswith("[]"):
        if isinstance(value, list):
            return [_validate(item, kind[:-2], f"{path}[{i}]", forward, errors)
                    for i, item in enumerate(value)]
    elif kind in FIELDS:
        if isinstance(value, dict):
            result = {}
            known = set()
            for spec, subtype in FIELDS[kind].items():
                key = spec.removesuffix("?")
                known.add(key)
                target = f"{path}.{key}"
                default = f"{kind}.{key}"
                if key in value:
                    result[key] = _validate(value[key], subtype, target, forward, errors)
                elif default in SCHEMA["defaults"]:
                    result[key] = SCHEMA["defaults"][default]
                elif not spec.endswith("?"):
                    errors.append(Violation("required", target, "缺少必填字段"))
            if not forward:
                for key in value:
                    if key not in known:
                        errors.append(Violation("unknown_field", f"{path}.{key}", "未知字段"))
            return result
    elif kind in TYPES:
        if TYPES[kind](value):
            return value
    elif value in SCHEMA["enums"][kind]:
        return value
    errors.append(Violation("type", path, f"应符合类型 {kind}"))
    return value


def _version(value, path, errors):
    rule = RULES["version"]
    match = isinstance(value, str) and re.fullmatch(rule["fullmatch"], value)
    if match and match[1] == str(rule["major_equals"]):
        # 无前导零，按位数和字典序比较，避免长整数转换限制。
        minor = (len(match[2]), match[2])
        minimum = str(rule["minor_at_least"])
        limit = str(rule["ignore_unknown_fields_only_above_minor"])
        if minor >= (len(minimum), minimum):
            return minor > (len(limit), limit)
    errors.append(Violation("version", path, "版本格式错误或不兼容"))
    return False


def _get(records, path):
    for key in path.split("."):
        records = records[key]
    return records


def _selection(d, errors):
    s, lic = RULES["selection"], RULES["license"]
    collection, key = s["unique_key"].split("[].")
    candidates = {}
    for i, c in enumerate(_get({"Decision": d}, collection)):
        path = f"{collection}[{i}]"
        if c[key] in candidates:
            errors.append(Violation("selection", f"{path}.{key}", "候选 ID 重复"))
        candidates[c[key]] = (c, path)
        field = lic["verified_requires_non_null"].split(".")[-1]
        if c["license_status"] == "verified" and c[field] is None:
            errors.append(Violation("license", f"{path}.{field}", "已核权须提供依据"))

    action = d["action"]
    if action in s["selected_id_required_for"] and d["selected_id"] is None:
        errors.append(Violation("selection", "Decision.selected_id", "必须选中候选"))
    if action in s["selected_id_null_for"] and d["selected_id"] is not None:
        errors.append(Violation("selection", "Decision.selected_id", "此动作须留空"))

    seen = set()
    for ref in s["resolve_non_null_ids"]:
        base = ref.removesuffix("[]")
        value = _get({"Decision": d}, base)
        many = ref.endswith("[]")
        for i, identifier in enumerate(value if many else [value]):
            if identifier is None:
                continue
            path = f"{base}[{i}]" if many else base
            if identifier in seen and s["distinct_resolved_ids"]:
                errors.append(Violation("selection", path, "候选引用重复"))
            seen.add(identifier)
            if identifier not in candidates:
                errors.append(Violation("selection", path, "引用的候选不存在"))
                continue
            c, target = candidates[identifier]
            if len(c["evidence"]) < s["each_resolved_candidate_min_evidence"]:
                errors.append(Violation("selection", target + ".evidence", "候选证据不足"))
            required = (lic["alternatives_require_verified"] if many else
                        action in lic["selected_requires_verified_for"])
            if required and c["license_status"] != "verified":
                errors.append(Violation("license", target + ".license_status", "候选许可未核实"))


BUNDLE_KEYS = frozenset({
    "request", "decision", "outcome", "short_card",
    "case_id", "group", "description", "expect_valid", "expected_rule_ids",
})


def validate_bundle(bundle: dict) -> list[Violation]:
    if not isinstance(bundle, dict):
        return [Violation("type", "$", "需要 JSON 对象")]
    errors = []
    for key in bundle:
        if key not in BUNDLE_KEYS:
            errors.append(Violation("unknown_field", f"$.{key}", "未知包顶层字段"))
    records = {}
    for path in RULES["version"]["fields"]:
        model, field = path.split(".")
        key = model.lower()
        # 样例包用 null 表示尚未回填，记录内部仍按字段类型处理 null。
        if model == "Outcome" and bundle.get(key) is None:
            continue
        if key not in bundle:
            errors.append(Violation("required", model, "缺少记录"))
            continue
        raw = bundle[key]
        forward = isinstance(raw, dict) and _version(raw.get(field), path, errors)
        records[model] = _validate(raw, model, model, forward, errors)

    network = RULES["network"]
    r, d = records.get("Request"), records.get("Decision")
    if isinstance(r, dict) and r.get("network_policy") in network["forbidden_policy"]:
        errors.append(Violation("network", "Request.network_policy", "禁止此网络策略"))
    skip = RULES["skip_search"]
    if isinstance(d, dict) and isinstance(d.get("usage"), dict):
        if d["usage"].get("external_requests") == skip["external_requests"]:
            path = skip["required_nonblank"]
            if not _text(d.get(path.split(".")[-1])):
                errors.append(Violation("skip_search", path, "须说明跳过外搜的原因"))
            if d.get("action") not in skip["allowed_actions"]:
                errors.append(Violation("skip_search", "Decision.action", "跳过外搜时动作无效"))
    if errors:
        return errors

    links = RULES["links"]
    pairs = links["equal"] + (links["equal_if_outcome_present"] if "Outcome" in records else [])
    for left, right in pairs:
        if _get(records, left) != _get(records, right):
            errors.append(Violation("links", left, f"与 {right} 不一致"))

    checks = [network["require"]]
    if d["usage"]["external_requests"] > 0:
        checks.append(network["positive_external_requests_require"])
    if d["status"] == "needs_approval":
        checks.append(network["needs_approval_requires"])
    if d["status"] == "partial":
        checks.append(network["partial_requires"])
    for check in checks:
        for path, expected in check.items():
            actual = _get(records, path)
            valid = _text(actual) if expected == "nonblank" else actual == expected
            if not valid:
                errors.append(Violation("network", path, "外搜记录与授权条件不符"))

    ready = d["status"] == "ready"
    rule = RULES["status"]["ready" if ready else "non_ready"]
    count = len(d["missing_evidence"])
    if (count != rule["missing_evidence_count"] if ready else count < rule["missing_evidence_min"]):
        errors.append(Violation("status", "Decision.missing_evidence", "阻塞项数量与状态不符"))
    if (d["action"] == rule["forbid_action"] if ready else d["action"] != rule["require_action"]):
        errors.append(Violation("status", "Decision.action", "动作与状态不符"))
    _selection(d, errors)
    if "short_card" in bundle and not errors:
        errors.extend(verify_short_card(d, bundle["short_card"]))
    return errors


def _escape(value):
    escaped = re.sub(r"([\\\x60*_{}\[\]()<>#+!|~&])", r"\\\1", str(value))
    return escaped.replace("\r", r"\r").replace("\n", r"\n")


STATUS_LABELS = {
    "ready": "可直接按建议推进",
    "needs_approval": "需要你先批准外搜",
    "blocked": "信息不全，暂时卡住",
    "partial": "外搜未跑完，先暂缓",
}
ACTION_LABELS = {
    "use": "直接复用",
    "wrap": "封装后复用",
    "adapt": "微调后复用",
    "reference": "参考思路后自己写（不可直接抄代码）",
    "build": "自己从头写",
    "defer": "先暂缓",
}
KIND_LABELS = {
    "local": "本项目已有代码",
    "skill": "已有 Skill",
    "library": "第三方库",
    "framework": "框架",
    "template": "模板",
    "repository": "公开仓库",
    "module": "子模块",
    "mcp": "MCP 工具",
}
LICENSE_LABELS = {
    "verified": "协议已核清",
    "unknown": "协议不明（暂不可直接采用）",
    "conflict": "协议冲突（不可采用）",
}


def render_short_card(decision: dict) -> str:
    """输入为已通过契约校验的 Decision，输出确定性白话 Markdown 列表卡片。"""
    d = decision
    lines = []

    selected = d["selected_id"]
    conclusion = f"{ACTION_LABELS[d['action']]}（{STATUS_LABELS[d['status']]}）"
    if selected is not None:
        conclusion += f"｜推荐项：{_escape(selected)}"
    lines.append(f"- **结论**：{conclusion}")
    lines.append(
        f"- **要不要上网搜**：{_escape(d['search_reason'])}｜本次联网 {_escape(d['usage']['external_requests'])} 次"
    )
    if selected is not None:
        c, = (item for item in d["candidates"] if item["canonical_id"] == selected)
        e = c["evidence"][0]
        lines.append(
            f"- **找到的依据**：{KIND_LABELS[c['kind']]}（版本 {_escape(c['revision'])}）｜"
            f"来源：{_escape(e['source'])}（{_escape(e['locator'])}，核查时间 {_escape(e['observed_at'])}，已读范围：{_escape(e['scope_read'])}）"
        )
        cost = "未测" if c["estimated_cost_range"] is None else c["estimated_cost_range"]
        lines.append(f"- **协议与成本**：{LICENSE_LABELS[c['license_status']]}｜预计成本：{_escape(cost)}")
    alt_parts = []
    if d["alternatives"]:
        alt_parts.append("备选：" + ", ".join(map(_escape, d["alternatives"])))
    if d["rejected_reasons"]:
        alt_parts.append("淘汰理由：" + ", ".join(map(_escape, d["rejected_reasons"])))
    if alt_parts:
        lines.append("- **备选与淘汰**：" + "｜".join(alt_parts))

    gap_parts = []
    if d["missing_evidence"]:
        gap_parts.append("卡点：" + ", ".join(map(_escape, d["missing_evidence"])))
    gap_parts.append("下一步：" + _escape(d["next_test"]))
    lines.append("- **卡点与下一步**：" + "｜".join(gap_parts))
    return "\n".join(lines)


def verify_short_card(decision: dict, short_card_md: str) -> list[Violation]:
    if short_card_md == render_short_card(decision):
        return []
    return [Violation("short_card", "short_card", "短卡与决策重渲染结果不一致")]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("file", nargs="?", type=Path)
    group.add_argument("--examples-dir", type=Path)
    args = parser.parse_args(argv)
    paths = [args.file] if args.file else sorted(args.examples_dir.glob("*.json"))
    if not paths:
        parser.error("目录中没有 JSON 文件")
    failed = False
    for path in paths:
        try:
            errors = validate_bundle(read_json(path))
        except (OSError, ValueError, RecursionError) as exc:
            errors = [Violation("json", "$", f"读取或解析失败（{type(exc).__name__}）")]
        for error in errors:
            print(f"{path}: {error.rule_id} {error.path} {error.message}")
        if not errors:
            print(f"{path}: OK")
        failed |= bool(errors)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
