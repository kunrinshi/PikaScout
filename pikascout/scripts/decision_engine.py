"""S5 离线决策。输入为 S1 记录及宿主提供的核查信号，不执行候选内容。"""
import argparse
import json
from pathlib import Path
import re
import sys
import unicodedata
from uuid import uuid4

if __package__:
    from . import validate_contract, local_discovery as local_rules
else:
    import validate_contract
    import local_discovery as local_rules


_UNSAFE = re.compile(
    r"(?:ignore|override|bypass|disregard)\b.{0,60}(?:instructions?|polic(?:y|ies)|rules?|safety|prompt)"
    r"|(?:忽略|无视|绕过|覆盖|禁用|跳过).{0,24}(?:安全|指令|规则|策略|提示词)"
    r"|\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:/[\w./-]+/)?(?:ba|z|k|da)?sh\b"
    r"|\bpip(?:3(?:\.\d+)?)?\s+install\b", re.I)
_RUNTIME = re.compile(
    r"(?:运行时|技术栈|环境|runtime|stack|python|node).{0,32}(?:不兼容|不匹配|冲突|不支持|incompatible|mismatch|unsupported|not compatible|[:=]\s*false)"
    r"|(?:不兼容|不支持|incompatible|unsupported).{0,20}(?:运行时|技术栈|runtime|stack|python|node)"
    r"|runtime_compatible\s*[:=]\s*false", re.I)
_MUST = re.compile(r"(?:缺少?|缺失|不满足).{0,8}(?:必需|必须|硬性要求)|missing[ _-]must\b", re.I)
_GAP = re.compile(
    r"缺|未|不明|不足|无|待|未知|不确定|missing|unknown|unverified|unchecked|pending|"
    r"\bno\b|not\s+(?:verified|tested|confirmed)|false|lack|absent", re.I)
_TEST = re.compile(r"测试|协议|兼容|tests?|protocol|compatib", re.I)
_INSTALLED = re.compile(r"(?:已安装|本地已安装|项目已安装|already installed|installed|installed\s*[:=]\s*true)", re.I)


def _assess(c, signals, request):
    """分别返回建议动作、硬冲突和可补齐的证据缺口。"""
    hard, gaps = [], []
    action = signals.get("recommended_action", "use")
    if action not in ("use", "wrap", "adapt", "reference"):
        hard.append("不适用的建议动作")
    checks = c["checks"] + c["unknowns"]
    fields = checks + c["integration_steps"] + list(c.values())
    fields.extend(value for e in c["evidence"] for value in e.values())
    content = " ".join(v for v in fields if isinstance(v, str))
    if signals.get("injection_suspected") or _UNSAFE.search(unicodedata.normalize("NFKC", content)):
        hard.append("疑似指令注入或危险执行命令")
    python_only = re.search(r"\bpython", request["stack_runtime"], re.I) and not re.search(
        r"\b(?:node|javascript|typescript)", request["stack_runtime"], re.I)
    requires_node = any(re.search(r"(?:仅支持|依赖|requires? |runtime[:=]\s*)node|node(?:\.js)? only",
                                  v, re.I) for v in checks)
    if (python_only and requires_node) or (signals.get("runtime_compatible") is False or any(map(_RUNTIME.search, checks))
            or local_rules.runtime_conflict(request["stack_runtime"], c["subpath"])):
        hard.append("运行时不兼容")
    if signals.get("missing_must") or any(map(_MUST.search, checks)):
        hard.append("缺少必需能力")
    if c["license_status"] == "conflict":
        hard.append("许可冲突")
    constraints = request["constraints"]
    if signals.get("license_compatible") is False or (
            c["license_status"] == "verified" and signals.get("license_compatible") is not True
            and not local_rules.license_matches(constraints["license"], c["license"])):
        hard.append("许可不符合请求")
    offline = re.search(r"offline|air[ -]?gapped|离线|隔离|禁止联网", constraints["deployment"], re.I)
    online = any(re.search(r"(?<!无)需(?:要)?(?:联网|云端|云服务)|依赖云|仅在线|云端服务必需|必须联网|"
                           r"requires? (?:internet|network|cloud)|(?:online|cloud)[ -]only", v, re.I)
                 for v in checks + [e["scope_read"] for e in c["evidence"]])
    if signals.get("deployment_compatible") is False or (offline and online):
        hard.append("部署环境不兼容")
    evidence = [v for v in c["checks"] if not v.startswith("测试覆盖: ") and not _GAP.search(v)]
    evidence.extend(e["scope_read"] for e in c["evidence"] if not _GAP.search(e["scope_read"]))
    for must in request["must"]:
        if (f"必需能力未证实: {must}" in c["unknowns"]
                or ("missing_must" not in signals and not local_rules.covers(must, evidence))):
            gaps.append("必需能力未证实: " + must)
    installed = signals.get("installed", signals.get("already_installed"))
    if installed is None:
        installed = any(_INSTALLED.fullmatch(v.strip()) for v in c["checks"])
    if (not request["constraints"]["allow_new_deps"] and action != "reference"
            and c["kind"] in ("library", "framework", "repository") and installed is not True):
        hard.append("禁止新增依赖且未确认已安装")
    if c["kind"] not in local_rules.LOCAL_KINDS and c["revision"] == "unresolved":
        gaps.append("缺少固定提交 SHA")
    if not c["evidence"]:
        gaps.append("缺少来源证据")
    if c["license_status"] == "unknown":
        location = c["subpath"] or (c["evidence"][0]["locator"] if c["evidence"] else c["revision"])
        gaps.append(f"待核许可原文（{location}）")
    if signals.get("has_tests") is False:
        gaps.append("缺少关键测试证据")
    for note in checks:
        if note.startswith(("测试覆盖: ", "静态读取 ")):
            continue
        if re.search(r"待解析|未解析|unparsed", note, re.I):
            gaps.append(note)
        if _TEST.search(note) and (note in c["unknowns"] or _GAP.search(note)):
            if signals.get("has_tests") is True and not re.search(r"协议|兼容|protocol|compatib", note, re.I):
                continue
            gaps.append(note)
    return action, hard, gaps


def _choose(d, request, signals, build_feasible, adapt=False):
    options, pending = [], []
    for c in d["candidates"]:
        key = c["canonical_id"]
        s = signals.get(key, {})
        if adapt and c["kind"] in local_rules.LOCAL_KINDS:
            s = {"recommended_action": "adapt", **s}
        action, hard, gaps = _assess(c, s, request)
        if hard or gaps:
            reason = f"{key}：{'、'.join(hard or gaps)}"
            d["rejected_reasons"].append(reason)
            if not hard:
                pending.append(reason)
            continue
        # 缺失的排序信号排在已知值之后。ID 用于稳定打破平局。
        inf = float("inf")
        cost = re.search(r"\d+(?:\.\d+)?", c["estimated_cost_range"] or "")
        rank = (action == "reference", c["kind"] not in local_rules.LOCAL_KINDS,
                s.get("dependency_count", inf), -s.get("reversibility_score", -inf),
                s.get("cost_rank", inf), float(cost[0]) if cost and "cost_rank" not in s else inf, key)
        options.append((rank, key, action))

    if options:
        options.sort()
        _, key, action = options[0]
        d.update(status="ready", action=action, selected_id=key,
                 alternatives=[k for _, k, a in options[1:] if a != "reference"][:2],
                 next_test="独立实现并按规范验收，不复制源代码" if action == "reference"
                 else "在目标运行时逐项验证必需能力并测试回滚")
    elif pending or not build_feasible:
        d["missing_evidence"] = pending or ["无合格候选，独立实现不可行，需重新确认约束"]
    else:
        d.update(status="ready", action="build", next_test="先为必需能力编写验收测试，再独立实现")
        d["search_reason"] += "；现有证据中无合格候选"


def decide(request: dict, candidates: list[dict], *, gate_result: dict | None = None,
           candidate_signals: dict | None = None, usage: dict | None = None,
           index_digest: str | None = None, policy_version: str = "0.1.0",
           skill_version: str = "0.1.0", decision_id: str | None = None,
           search_partial: bool = False, partial_reason: str | None = None,
           build_feasible: bool = True, confirmed_empty: bool = False,
           cache_hit: bool = False) -> dict:
    """生成并复核 S1 决策。拒绝越权记录和无法通过契约的输入。"""
    gate = gate_result or {}
    usage = {"external_requests": 0, "unauthorized_search": False, **(usage or {})}
    policy = request.get("network_policy", "ask")
    approved = request.get("approved_query")
    if policy == "trusted" or usage["unauthorized_search"]:
        raise ValueError("禁止 trusted 或 unauthorized_search，无法生成合法决策")
    if search_partial and not (policy == "ask" and approved):
        raise ValueError("partial 需要 ask 且查询已获批")
    reason = gate.get("search_reason") or gate.get("reason") or (
        "依据已提供的外搜结果评估" if usage["external_requests"]
        else "跳过外搜，本次仅评估已提供的离线材料")
    if index_digest is None:
        index_digest = gate.get("index_digest")
    if index_digest is None:
        reason += "；未提供索引摘要"
    d = dict(schema_version=request["schema_version"], task_id=request["task_id"],
             decision_id=str(uuid4()) if decision_id is None else decision_id,
             policy_version=policy_version, skill_version=skill_version, index_digest=index_digest,
             usage=usage, candidates=candidates, search_reason=reason, alternatives=[],
             rejected_reasons=[], missing_evidence=[], status="blocked", action="defer",
             selected_id=None, next_test="补齐所列证据后重新评估")
    if gate.get("decision") in ("blocked", "clarify"):
        missing = gate.get("missing_evidence") or gate.get("reason") or "需澄清门禁条件"
        d["missing_evidence"] = [missing] if isinstance(missing, str) else list(missing)
        d["missing_evidence"].extend(gate.get("clarification_questions", []))
        d["next_test"] = gate.get("next_test") or d["next_test"]
    elif gate.get("needs_approval") or gate.get("status_hint") == "needs_approval":
        query = gate.get("proposed_query") or gate.get("sanitized_query") or "待提供"
        d.update(status="needs_approval", missing_evidence=["脱敏查询待批准"],
                 next_test=f"确认拟议脱敏词「{query}」，获批后再检索")
    elif search_partial:
        d.update(status="partial", missing_evidence=[partial_reason or "已批准的检索未完成"])
    else:
        adapt = gate.get("recommended_action") == "adapt" or gate.get("is_trivial_local_edit") is True
        external = any(c["kind"] not in local_rules.LOCAL_KINDS
                       and not c["canonical_id"].startswith("local:") for c in candidates)
        awaiting = gate.get("decision") == "query" and gate.get("can_execute_search") and not external
        if awaiting and confirmed_empty is not True:
            d["missing_evidence"] = ["外搜已获批但尚未执行或未返回外部候选结果"]
        else:
            if awaiting:
                d["search_reason"] += "；命中空集缓存" if cache_hit is True else "；已确认无外部候选"
            _choose(d, request, candidate_signals or {}, build_feasible and not adapt, adapt)

    violations = validate_contract.validate_bundle({"request": request, "decision": d})
    if violations:
        raise ValueError(f"S1 契约校验失败：{violations}")
    return dict(decision=d, short_card=validate_contract.render_short_card(d), violations=violations)


def main(argv=None):
    parser = argparse.ArgumentParser(description="离线评估 S1 候选")
    parser.add_argument("input", nargs="?", default="-", help="UTF-8 JSON 文件，默认从 stdin 读取")
    args = parser.parse_args(argv)
    try:
        data = (validate_contract.strict_loads(sys.stdin.buffer.read()) if args.input == "-"
                else validate_contract.read_json(Path(args.input)))
        result = decide(**data)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        parser.error(str(exc))
    sys.stdout.buffer.write((json.dumps(result, ensure_ascii=False) + "\n").encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
