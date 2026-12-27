"""S6 单次 Scout。仅宿主可注入 transport，CLI 只支持离线回放。"""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import stat
import sys
import tempfile
import time

if __name__ == "__main__":
    sys.dont_write_bytecode = True

if __package__:
    from . import decision_engine, local_discovery, public_search, search_gate, validate_contract
else:
    import decision_engine, local_discovery, public_search, search_gate, validate_contract


INDEX = "pikascout-s2.json"
SEARCH = "pikascout-s4.json"


def _directory(value, *, create=False):
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts or str(path).startswith(("//", "\\\\")):
        raise ValueError("需要本地专用绝对目录")
    for part in [*reversed(path.parents), path]:
        if create and not os.path.lexists(part):
            part.mkdir()
        if local_discovery._boundary(part) or not part.is_dir():
            raise ValueError("不安全的目录")
    return path


def _regular(path):
    if not os.path.lexists(path):
        return False
    if local_discovery._boundary(path):
        raise ValueError("不安全的缓存路径")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("缓存必须为独立普通文件")
    return True


def _load_index(index):
    if not _regular(index):
        return None
    data = validate_contract.read_json(index)
    if (not isinstance(data, dict) or data.get("format") != "pikascout-s2-v1"
            or not isinstance(data.get("entries"), list)
            or data.get("index_digest") != local_discovery._hash_json(data["entries"])):
        raise ValueError("拒绝修改非 S2 索引")
    for entry in data["entries"]:
        if not isinstance(entry, dict) or not all(isinstance(entry.get(k), str) for k in
                ("root", "subpath", "digest", "kind", "name", "canonical_id", "path")):
            raise ValueError("S2 索引条目无效")
    return data


def clear_scout_cache(cache_dir):
    """显式清理，先核对两种文件的归属。"""
    try:
        folder = _directory(cache_dir)
    except FileNotFoundError:
        return []
    index = folder / INDEX
    paths = []
    if _load_index(index) is not None:
        paths.append(index)
    if _regular(folder / SEARCH):
        cache = public_search.FileSearchCache(folder, write_authorized=True)
        if cache.clear():
            paths.append(cache.path)
    if index in paths:
        index.unlink()
    return [str(p) for p in paths]


def build_outcome(decision, accounting, **review):
    """返回待人工补全的草稿，reviewed_at 留空以防误收。"""
    draft = dict(schema_version=decision["schema_version"], decision_id=decision["decision_id"],
                 staged_cost=list(accounting["staged_cost"]), share_scope="none",
                 environment_summary="", actual_choice="", test_evidence=[],
                 human_intervention="", rollback_reason=None, reviewed_at="")
    if review.keys() - draft.keys() or {"schema_version", "decision_id", "staged_cost"} & review.keys():
        raise ValueError("非法回填字段")
    return draft | review


def _check(bundle):
    errors = validate_contract.validate_bundle(bundle)
    if errors:
        raise ValueError(f"S1 契约校验失败 {errors}")


def validate_outcome(request, decision, outcome, *, record_dir=None):
    if not isinstance(outcome, dict):
        raise ValueError("需要人工回填 Outcome")
    _check(dict(request=request, decision=decision, outcome=outcome))
    path = None
    if request.get("write_authorized") is True and record_dir is not None:
        folder = _directory(record_dir, create=True)
        raw = public_search._encode(outcome)
        path = folder / ("pikascout-outcome-" + sha256(raw).hexdigest() + ".json")
        stream = tempfile.NamedTemporaryFile(dir=folder, delete=False)
        temp = Path(stream.name)
        try:
            with stream:
                stream.write(raw)
            try:
                os.link(temp, path)  # 原子发布，不覆盖同名文件。
            except FileExistsError:
                if not _regular(path) or path.read_bytes() != raw:
                    raise ValueError("结果文件冲突")
        finally:
            temp.unlink(missing_ok=True)
    return dict(violations=[], record_file=str(path) if path else None)


def _replay(fixture, approved):
    data = fixture
    if isinstance(fixture, (str, os.PathLike)):
        path = Path(fixture)
        if not path.is_absolute():
            path = Path.cwd() / path
        try:
            _directory(path.parent)
            if not _regular(path):
                raise ValueError("需要本地普通回放文件")
            data = validate_contract.read_json(path)
        except (OSError, RecursionError) as exc:
            raise ValueError("回放文件无法安全读取") from exc
    if (not isinstance(data, dict) or not isinstance(data.get("request"), dict)
            or not isinstance(data.get("responses"), list)):
        raise ValueError("回放夹具结构无效")
    if "approved_query" not in data["request"] or data["request"]["approved_query"] != approved:
        raise ValueError("回放查询与授权不符")
    for row in data["responses"]:
        if (not isinstance(row, (list, tuple)) or len(row) != 3
                or type(row[0]) is not int or not isinstance(row[1], dict)):
            raise ValueError("回放响应结构无效")
    rows = iter(data["responses"])

    def send(_):
        row = next(rows, None)
        if row is None:
            raise ValueError("回放响应不足")
        return row

    return send


def run_scout(request, *, task_hints=None, internal_terms=(), candidate_signals=None,
              search_transport=None, replay_fixture=None, clock=time.time, cache_dir=None,
              cache_enabled=True, project_scope=None, policy_version="0.1.0",
              skill_version="0.1.0", decision_id=None, build_feasible=True, previous_index=None):
    """运行 Scout，人工回填由 validate_outcome 单独处理。"""
    start = last = time.perf_counter()
    log = []

    def stage(name, status, notes, stats=None):
        nonlocal last
        now = time.perf_counter()
        stats = stats or {}
        log.append(dict(stage=name, status=status, elapsed_ms=round((now - last)*1000, 3),
                        external_requests=stats.get("external_requests", 0),
                        estimated_context_tokens=stats.get("estimated_context_tokens", 0),
                        token_source=stats.get("token_estimation_method", "host_unmeasured"),
                        notes=notes))
        last = now

    # 决策尚未生成，只忽略这一项缺失。非法 Request 不得触发写入或传输。
    errors = [e for e in validate_contract.validate_bundle({"request": request})
              if e.path != "Decision"]
    if errors:
        raise ValueError(f"Request 无效 {errors}")
    if search_transport is not None and replay_fixture is not None:
        raise ValueError("transport 与回放只能选一个")
    internal_terms = tuple(internal_terms)
    folder = None
    if (request.get("write_authorized") is True and cache_enabled is True
            and cache_dir is not None and Path(cache_dir).is_absolute()):
        folder = _directory(cache_dir, create=True)
        disk_index = _load_index(folder / INDEX)
        if previous_index is None:
            previous_index = disk_index
    local = local_discovery.discover_local(request, previous_index=previous_index,
                                          cache_path=folder / INDEX if folder else None)
    stage("s2_local_discovery", "blocked" if local["read_errors"] else "ok",
          f"local_roots 命中 {len(local['hits'])}，读取错误 {len(local['read_errors'])}")
    gate = search_gate.evaluate_search_gate(request, local, internal_terms=internal_terms,
                                            task_hints=task_hints)
    stage("s3_search_gate", "ok" if gate["status_hint"] == "ready" else gate["status_hint"],
          gate["search_reason"])
    search = dict(candidates=[], usage=dict(external_requests=0, unauthorized_search=False),
                  search_partial=False, partial_reason=None, confirmed_empty=False,
                  cache_hit=False, budget_usage={})
    if gate["decision"] == "query" and gate["can_execute_search"] is True:
        cache = (public_search.FileSearchCache(folder, write_authorized=True)
                 if folder else public_search.MemorySearchCache())
        transport = search_transport
        if replay_fixture is not None:
            transport = _replay(replay_fixture, gate["approved_query"])
        scope = project_scope
        if scope is None and request["local_roots"]:
            scope = local_discovery._hash_json(
                [str(Path(root).absolute()) for root in request["local_roots"]])
        search = public_search.run_public_search(
            request, gate, transport=transport, clock=clock, cache=cache,
            cache_enabled=cache_enabled, internal_terms=internal_terms,
            project_scope=scope, policy_version=policy_version,
            adapter_id="github-injected" if search_transport is not None else "github-replay")
        source = "cache" if search["cache_hit"] else (
            "replay" if replay_fixture is not None else "transport" if transport else "none")
        notes = [source, *search["errors"], *search["cache_errors"]]
        stage("s4_public_search", "partial" if search["search_partial"] else "ok",
              " / ".join(notes), search["budget_usage"])
    else:
        stage("s4_public_search", "skipped", gate["search_reason"],
              {"token_estimation_method": "none_local_only"})

    state = {k: search[k] for k in ("usage", "search_partial", "partial_reason",
                                    "confirmed_empty", "cache_hit")}
    result = decision_engine.decide(
        request, local["hits"] + search["candidates"], gate_result=gate,
        candidate_signals=candidate_signals, build_feasible=build_feasible,
        policy_version=policy_version, skill_version=skill_version, decision_id=decision_id, **state)
    decision = result["decision"]
    stage("s5_decision", "ok" if decision["status"] == "ready" else decision["status"],
          decision["action"])
    _check(dict(request=request, decision=decision, short_card=result["short_card"]))
    stage("s1_validation", "ok", "Decision + short_card")
    stats = search["budget_usage"]
    count = sum(row["external_requests"] for row in log)
    if count != decision["usage"]["external_requests"]:
        raise ValueError("请求记账不一致")
    costs = [f"{row['stage']}: {row['elapsed_ms']}ms" for row in log]
    if stats:
        costs.extend([f"s4: {count} requests", f"s4: {stats['estimated_context_tokens']} estimated tokens"])
    accounting = dict(total_elapsed_ms=round((last-start)*1000, 3), **decision["usage"],
                      estimated_context_tokens=stats.get("estimated_context_tokens", 0),
                      token_estimated=stats.get("token_estimated", False),
                      token_source=stats.get("token_estimation_method", "none_local_only"),
                      staged_cost=costs)
    files = [str(folder / name) for name in (INDEX, SEARCH)
             if folder and _regular(folder / name)]
    return dict(**result, **state, budget_usage=stats, stage_log=log, accounting=accounting,
                outcome_template=build_outcome(decision, accounting), cache_files=files,
                outcome_instructions="请填写环境、实际选择、测试证据、人工介入、回滚原因及带时区复核时间。")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", nargs="?", default="-")
    for name in ("replay-fixture", "cache-dir", "record-dir", "clear-cache", "outcome-file"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.record_dir is not None and (not args.outcome_file or args.clear_cache):
            raise ValueError("--record-dir 仅用于通过 --outcome-file 保存 Outcome")
        if args.clear_cache:
            result = dict(cleared=clear_scout_cache(args.clear_cache))
        else:
            data = (validate_contract.strict_loads(sys.stdin.buffer.read().decode("utf-8-sig"))
                    if args.input == "-" else validate_contract.read_json(Path(args.input)))
            request = data.get("request", data)
            if args.outcome_file:
                outcome = validate_contract.read_json(args.outcome_file)
                result = validate_outcome(request, data["decision"], outcome, record_dir=args.record_dir)
            else:
                fields = ("task_hints", "internal_terms", "candidate_signals", "project_scope",
                          "build_feasible", "decision_id")
                options = {k: data[k] for k in fields if k in data} if "request" in data else {}
                result = run_scout(request, replay_fixture=args.replay_fixture,
                                   cache_dir=args.cache_dir, **options)
        sys.stdout.buffer.write(public_search._encode(result) + b"\n")
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        sys.stdout.buffer.write(public_search._encode(dict(violations=[str(exc)])) + b"\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
