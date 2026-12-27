"""S3 离线门禁。CLI 从 stdin 或文件读取 {request, local_result, ...}。"""
import argparse
import json
from pathlib import Path
import re
import sys
import unicodedata

if __package__:
    from . import local_discovery as local_rules
else:
    import local_discovery as local_rules


_PATTERNS = {
    "credential": r"""(?:[\w-]*(?:token|password|passwd|secret|api[_-]?key|authorization)\s*[:=]\s*(?:bearer\s+|basic\s+)?(?:"[^"]*"|'[^']*'|\S*)|(?:bearer|basic)\s+\S+|(?:sk-|gh[pousr]_|github_pat_|AKIA|xox[baprs]-)\S*)""",
    "url": r"(?:[a-z][a-z0-9+.-]*://|www\.|mailto:)\S*",
    "email": r"\S+@\S+",
    "path": r"""(?:[a-z]:[\\/]|\.{1,2}[\\/]|~[\\/]|\\|(?<!\w)/)\S*""",
    "host": r"(?:[\w-]+\.)+(?:[a-z]{2,})(?![\w-])|localhost\b|(?:\d{1,3}\.){3}\d{1,3}|(?:[a-f0-9]{0,4}:){2,}[a-f0-9:]*",
    "internal": r"[\w-]*(?:internal|private|project[\w-]+)[\w-]*",
}
_RULES = [(name, re.compile(pattern, re.I)) for name, pattern in _PATTERNS.items()]


def _matches(text, terms):
    for name, pattern in _RULES:
        for match in pattern.finditer(text):
            if name == "host" and match.group().casefold() in {"node.js", "vue.js", "next.js"}:
                continue
            yield name, match.start(), match.end()
    for term in terms:
        if term.strip():
            for match in re.finditer(re.escape(term.strip()), text, re.I):
                yield "internal", match.start(), match.end()


def _normalize(text):
    return unicodedata.normalize("NFKC", text)


def check_query_safety(query: str, internal_terms=()) -> list[str]:
    if not isinstance(query, str) or not query.strip():
        return ["empty"]
    text = _normalize(query)
    risks = {name for name, _, _ in _matches(text, [_normalize(t) for t in internal_terms])}
    if any(unicodedata.category(c).startswith("C") for c in query):
        risks.add("control")
    if "%" in text or "@" in text or "-----BEGIN" in text.upper():
        risks.add("opaque")
    return sorted(risks)


def sanitize_query(capability: str, must: list[str] | None = None, stack_runtime: str = "",
                   internal_terms: list[str] | tuple[str, ...] = ()) -> dict:
    terms = [_normalize(t) for t in internal_terms]
    fields = []
    removed = set()
    for value in (capability, *(must or []), stack_runtime):
        text = _normalize(value)
        matches = list(_matches(text, terms))
        if matches:
            removed.update(name for name, _, _ in matches)
            # 路径和凭据可能跨空格，从所在词起舍弃余下文本。
            cutoff = len(text)
            for name, start, end in matches:
                if name in ("credential", "path", "url"):
                    while start and not text[start - 1].isspace():
                        start -= 1
                    cutoff = min(cutoff, start)
                if name == "credential" and text[:end].rstrip().endswith(("=", ":")):
                    return dict(sanitized_query=None, is_safe=False, redactions=sorted(removed))
            chars = list(text)
            for _, start, end in matches:
                chars[start:end] = " " * (end - start)
            text = "".join(chars[:cutoff])
        fields.append(text.split())
    words = [word for group in fields for word in group]
    # 先检查完整文本，避免截短掩盖跨字段风险。已批准的词不经过此处。
    risks = check_query_safety(" ".join(words), terms)
    if risks:
        return dict(sanitized_query=None, is_safe=False, redactions=sorted(removed.union(risks)))
    unique = {}
    for word in words:
        unique.setdefault(word.casefold(), word)
    compact = list(unique.values())
    version = re.fullmatch(r"v?\d+(?:\.\d+)*", compact[-1], re.I)
    if len(compact) > 3 + bool(version):
        required = {w.casefold() for group in fields[1:] for w in group}
        required.update(k for k in unique if re.fullmatch(r"v?\d+(?:\.\d+)*", k))
        modifiers = {"a", "an", "the", "for", "with", "using", "to", "multi",
                     "multiple", "simple", "fast", "support", "please", "need"}
        core = [k for k in unique if k not in modifiers and k not in required
                and any(c.isalpha() for c in k)]
        if core:
            keep = required.union(core[:2 if required else 3])
            compact = [w for k, w in unique.items() if k in keep]
    query = " ".join(compact)
    risks = check_query_safety(query, terms)
    safe = not risks and any(c.isalnum() for c in query)
    return dict(sanitized_query=query if safe else None, is_safe=safe,
                redactions=sorted(removed.union(risks)))


_LIMITS = dict(max_queries=2, seconds=30, external_requests=8, context_tokens=2000)


def resolve_budget(depth: str = "standard", override: dict | None = None) -> dict:
    if depth not in ("quick", "standard", "deep"):
        raise ValueError("invalid depth")
    if override is None:
        override = {}
    if not isinstance(override, dict) or override.keys() - {"seconds", "external_requests", "context_tokens"}:
        raise ValueError("invalid budget")
    result = {"depth": depth}
    for key, limit in _LIMITS.items():
        cap = limit // 2 if depth == "quick" else limit
        value = override.get(key, cap)
        if type(value) is not int or value < 0:
            raise ValueError("invalid limit")
        result[key] = min(value, cap)
    return result


def _private_names(request, local):
    generic = {"src", "lib", "app", "tests", "test", "spec", "main", "project", "skills",
               "skill", "license", "package", "index", "utils", "python", "node", "py", "js", "ts"}
    names = [Path(str(root).replace("\\", "/")).name for root in request.get("local_roots", [])]
    for item in [*local.get("entries", []), *local.get("hits", [])]:
        path = Path((item.get("subpath") or "").replace("\\", "/"))
        names.extend([item.get("name", ""), path.stem, *path.parts[:-1]])
        if item.get("root"):
            names.append(Path(item["root"].replace("\\", "/")).name)
        names.extend(alias for alias in item.get("aliases", []) if alias != path.name)
    for name in names:
        for part in [name, *re.split(r"[\W_]+|(?<=[a-z])(?=[A-Z])", name)]:
            if len(part) >= 2 and part.casefold() not in generic:
                yield part


def _scan_gaps(local, hits):
    gaps = list(local.get("missing_evidence") or [])
    for error in local.get("read_errors", []):
        if isinstance(error, dict):
            error = f"{error.get('path')} ({error.get('reason')})"
        gaps.append(f"本地读取失败: {error}")
    for skipped in local.get("skipped", []):
        if skipped.get("reason") in ("max_files", "too_large"):
            gaps.append(f"本地扫描截断: {skipped['path']} ({skipped['reason']})")
    ids = {h.get("canonical_id") for h in hits}
    for conflict in local.get("conflicts", []):
        if isinstance(conflict, dict):
            if conflict.get("name") in local_rules.BOILERPLATE:
                continue
            if ids.isdisjoint(conflict.get("canonical_ids", [])):
                continue
            conflict = f"{conflict['name']} " + ", ".join(conflict["canonical_ids"])
        gaps.append(f"本地同名冲突: {conflict}")
    return gaps


def evaluate_search_gate(request: dict, local_result: dict | None = None, *,
                         internal_terms=(), task_hints: dict | None = None) -> dict:
    hints = {} if task_hints is None else task_hints
    local = {} if local_result is None else local_result
    result = dict(decision="blocked", status_hint="blocked", can_execute_search=False,
                  needs_approval=False, proposed_query=None, approved_query=None,
                  redactions=[], missing_evidence=[], clarification_questions=[],
                  budget=dict.fromkeys(_LIMITS, 0))
    result["budget"]["depth"] = "standard"
    result["index_digest"] = local.get("index_digest") if isinstance(local, dict) else None
    result["recommended_action"] = ("adapt" if isinstance(hints, dict)
                                    and hints.get("is_trivial_local_edit") is True else None)

    def stop(reason, next_test="请核实阻塞项后重新评估。"):
        return dict(result, search_reason=reason, missing_evidence=[reason], next_test=next_test)

    def skip(reason):
        return dict(result, decision="skip", status_hint="ready", search_reason=reason,
                    next_test="在本地验证需求及回归测试。")

    policy = request.get("network_policy", "ask")
    try:
        result["budget"] = resolve_budget(request.get("depth", "standard"), request.get("budget"))
    except ValueError:
        return stop("深度或预算无效。")
    if policy not in ("offline", "ask"):
        return stop("仅支持 offline 和 ask 策略。")
    if not isinstance(hints, dict) or not isinstance(local, dict):
        return stop("本地检查或任务提示格式错误。")

    missing = [key for key in ("capability", "stack_runtime")
               if not isinstance(request.get(key), str) or not request[key].strip()]
    missing.extend(hints.get("missing_constraints") or [])
    if missing:
        questions = [f"请明确 {key} 的要求。" for key in missing]
        return dict(result, decision="clarify", search_reason="缺少关键约束。",
                    missing_evidence=missing, clarification_questions=questions,
                    next_test="补齐约束后重新检查本地能力。")

    hits = local.get("hits", [])
    if not isinstance(hits, list) or any(not isinstance(h, dict) for h in hits):
        return stop("本地命中格式错误。")
    constraints = request.get("constraints", {})
    if not isinstance(constraints, dict):
        return stop("约束格式错误。")
    gaps = _scan_gaps(local, hits)
    if hints.get("protocol_change_unverified"):
        gaps.append("协议变更尚未验证兼容性。")
    candidates = [h for h in hits if h.get("kind") in local_rules.LOCAL_KINDS]
    for hit in candidates:
        path = hit.get("subpath") or hit.get("canonical_id", "本地候选")
        if hit.get("license_status") != "verified" or not local_rules.license_matches(
                constraints.get("license", "any"), hit.get("license")):
            gaps.append(f"{path} 许可未核实或不符合要求")
        if not hit.get("evidence"):
            gaps.append(f"{path} 缺少来源证据")
        for note in hit.get("unknowns", []) + hit.get("checks", []):
            if note.startswith(("测试覆盖: ", "静态读取 ")):
                continue
            if re.search(r"缺少|缺失|待解析|未解析|未证实|未核|不兼容|不匹配|冲突|无测试|"
                         r"测试不足|测试缺口|测试未|未测试|未验证|missing|no tests?|unverified|mismatch", note, re.I):
                gaps.append(f"{path} {note}")
    if gaps:
        return dict(stop("本地检查存在阻塞项。"), missing_evidence=gaps)
    if candidates:
        return skip("本地实现已有证据且许可已核实，跳过外搜。")
    if hints.get("is_trivial_local_edit") is True:
        return skip("仅需本地微调，跳过外搜。")
    if "hits" not in local:
        return stop("缺少本地检查结果或命中证据。")
    deps = constraints.get("allow_new_deps")
    if deps is False:
        return skip("禁止新增依赖，跳过外搜，转向本地实现或自建。")
    if deps is not True:
        return stop("尚未确认是否允许新增依赖。")
    if policy == "offline":
        return stop("本地存在能力缺口，offline 禁止外搜。")
    if any(result["budget"][key] == 0 for key in _LIMITS):
        return stop("外搜预算已耗尽。")
    internal_terms = set(internal_terms).union(_private_names(request, local))
    approved = request.get("approved_query")
    if approved is not None:
        result["redactions"] = check_query_safety(approved, internal_terms)
        if result["redactions"]:
            return stop("已批查询为空或含敏感信息。", "请重新确认安全查询词。")
        return dict(result, decision="query", status_hint="ready", can_execute_search=True,
                    approved_query=approved, search_reason="本地能力不足，本次查询词已获批准。",
                    next_test="由宿主核实匿名公开 GitHub 访问边界与剩余预算。")

    must = request.get("must", [])
    if not isinstance(must, list) or not all(isinstance(item, str) for item in must):
        return stop("必需条件格式错误。")
    proposal = sanitize_query(request["capability"], must, request["stack_runtime"], internal_terms)
    result["redactions"] = proposal["redactions"]
    if not proposal["is_safe"]:
        return stop("无法生成安全查询词。", "请提供可公开的能力描述。")
    query = proposal["sanitized_query"]
    return dict(result, decision="query", status_hint="needs_approval", needs_approval=True,
                proposed_query=query, missing_evidence=["本次查询授权"],
                search_reason="本地能力不足，等待查询授权。",
                next_test=f"是否批准本次匿名搜索公开 GitHub？拟议查询词为「{query}」。")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", nargs="?", default="-")
    args = parser.parse_args(argv)
    try:
        data = json.loads(sys.stdin.read() if args.input == "-" else
                          Path(args.input).read_text(encoding="utf-8-sig"))
        if "request" in data:
            result = evaluate_search_gate(**data)
        else:
            result = evaluate_search_gate(data)
    except (OSError, ValueError, TypeError, AttributeError):
        print(json.dumps({"error": "invalid input"}))
        return 2
    print(json.dumps(result, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
