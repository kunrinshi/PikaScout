"""S4 仅离线。transport 接收单次 GET 描述，须遵守 timeout、max_bytes，
禁止凭据、重试和重定向，返回 (status, headers, body)。不提供联网实现。
"""
import argparse
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
from urllib.parse import urlencode, quote

if __package__:
    from . import local_discovery, search_gate, validate_contract
else:
    import local_discovery
    import search_gate
    import validate_contract

API = "https://api.github.com"
SEARCH = API + "/search/repositories"
MAX_BODY = 262144


def _encode(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True,
                      allow_nan=False).encode("utf8")


def _context_tokens(candidates):
    if not candidates:
        return 0
    return (len(_encode(candidates)) + 3) // 4


def build_cache_key(project_scope, approved_query, constraints, adapter_id="github-replay",
                    policy_version="0.1.0"):
    if not isinstance(project_scope, str) or not project_scope.strip():
        raise ValueError("需要项目隔离域")
    return sha256(_encode([project_scope, approved_query, constraints,
                           adapter_id, policy_version])).hexdigest()


class MemorySearchCache:
    """由调用方持有，跨调用共享时必须提供 project_scope。"""
    def __init__(self):
        self.entries = {}

    def get(self, key, now):
        if key in self.entries:
            start, items = self.entries[key]
            if 0 <= now - start < (86400 if items else 900):
                return deepcopy(items)
            del self.entries[key]
        return None

    def put(self, key, now, items):
        self.entries[key] = [now, deepcopy(items)]

    def clear(self):
        self.entries.clear()


class FileSearchCache(MemorySearchCache):
    """project_dir 是宿主明确指定的项目专用目录。未授权时仅用内存。"""
    def __init__(self, project_dir, *, write_authorized=False):
        super().__init__()
        self.path = None
        if write_authorized is True:
            if not project_dir or not Path(project_dir).is_absolute():
                raise ValueError("需要项目专用绝对路径")
            self.path = Path(project_dir) / "pikascout-s4.json"
            self._load()

    def _load(self):
        try:
            if local_discovery._boundary(self.path):
                raise ValueError("缓存路径不安全")
            info = self.path.lstat()
        except FileNotFoundError:
            self.entries = {}
            return False
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("缓存必须是独立普通文件")
        data = validate_contract.read_json(self.path)
        if (not isinstance(data, dict) or data.get("format") != "pikascout-s4-cache"
                or type(data.get("version")) is not int or data["version"] != 1
                or not isinstance(data.get("entries"), dict)):
            raise ValueError("缓存格式错误")
        entries = {}
        for key, entry in data["entries"].items():
            if not isinstance(entry, list) or len(entry) != 2:
                continue
            timestamp, candidates = entry
            if (type(timestamp) not in (int, float) or timestamp < 0
                    or not isinstance(candidates, list) or len(candidates) > 5):
                continue
            errors = []
            validate_contract._validate(candidates, "Candidate[]", "cache", False, errors)
            if not errors and all(c["kind"] == "repository" and c["license_status"] == "unknown"
                                  and c["evidence"] for c in candidates):
                entries[key] = entry
        self.entries = entries
        return True

    def get(self, key, now):
        if self.path:
            self._load()
        return super().get(key, now)

    def put(self, key, now, items):
        if self.path:
            self._load()
            for parent in reversed(self.path.parents):
                if os.path.lexists(parent):
                    if local_discovery._boundary(parent) or not parent.is_dir():
                        raise ValueError("缓存祖先路径不安全")
                else:
                    parent.mkdir()
            self._load()
            tmp = tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False)
            name = Path(tmp.name)
            try:
                with tmp:
                    tmp.write(_encode(dict(format="pikascout-s4-cache", version=1,
                                           entries={**self.entries, key: [now, items]})))
                self._load()
                os.replace(name, self.path)
            finally:
                name.unlink(missing_ok=True)
        super().put(key, now, items)

    def clear(self):
        deleted = False
        if self.path and self._load():
            self.path.unlink()
            deleted = True
        super().clear()
        return deleted


class _Partial(Exception):
    pass


def _pin(item):
    sha = item.get("sha")
    if isinstance(sha, str) and re.fullmatch("[0-9a-fA-F]{40}", sha):
        return sha.lower()
    return None


def _candidate(item, pin=None, spdx=None):
    name = item["full_name"]
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,39}/[A-Za-z0-9_.-]{1,100}", name) or (
            name.split("/")[1] in (".", "..") or item.get("private")
            or item.get("visibility", "public") != "public"):
        raise _Partial("非公开仓库或路径异常")
    revision = pin or "unresolved"
    notes = ["未读源码，测试待核"]
    if not pin:
        notes.append("未解析固定提交 SHA")
    if spdx:
        notes.append("仅核对根仓库许可元数据，待核目标版本 LICENSE 原文/目标路径/NOTICE")
    else:
        notes.append("待核目标路径 LICENSE 原文")
    parent = (item.get("parent") or {}).get("id")
    checks = [f"fork={bool(item.get('fork'))} parent={parent if type(parent) is int else '-'}"]
    # 放入独立证据字段，防止描述伪造 installed 等核查信号。
    evidence = dict(source="GitHub", locator="https://github.com/" + name,
                    observed_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    scope_read="仓库元数据" + ("及许可元数据" if spdx else ""))
    for field in ("description", "readme"):
        value = item.get(field)
        if isinstance(value, str) and value:
            clean = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", value)
            label = "已截断/未核实" if len(clean) > 256 else "未核实"
            evidence["scope_read"] += f" | {label} {field}: " + " ".join(clean[:256].split())
    return dict(canonical_id=f"github:repo:{item['id']}:/@{revision}", kind="repository",
                revision=revision, subpath=None, package_version=None, evidence=[evidence],
                license=spdx, license_status="unknown",
                checks=checks, unknowns=notes, integration_steps=[], estimated_cost_range=None)


def run_public_search(request, gate_result, *, transport=None, clock=time.time, query=None,
                      endpoint=SEARCH, per_page=5, cache=None, cache_enabled=True,
                      internal_terms=(), project_scope=None, adapter_id="github-replay", policy_version="0.1.0"):
    """一次只执行一个批准词。无隔离域时使用调用内缓存。"""
    start = clock()
    usage = dict(external_requests=0, unauthorized_search=False)
    stats = dict(queries=0, external_requests=0, elapsed_seconds=0,
                 estimated_context_tokens=0, token_estimated=True,
                 token_estimation_method="s4_utf8_bytes_div_4_est")
    items = []
    result = dict(candidates=items, usage=usage, budget_usage=stats, errors=[], cache_errors=[],
                  search_partial=False, partial_reason=None, cache_hit=False, confirmed_empty=False)
    approved = request.get("approved_query")
    if (request.get("network_policy", "ask") != "ask" or not isinstance(approved, str)
            or not approved.strip() or gate_result.get("decision") != "query"
            or gate_result.get("can_execute_search") is not True
            or gate_result.get("needs_approval") is True
            or gate_result.get("approved_query") != approved
            or (query is not None and query != approved) or endpoint != SEARCH
            or search_gate.check_query_safety(approved, internal_terms)):
        usage["unauthorized_search"] = True
        result["errors"].append("未授权或查询范围不符")
        return result

    limits = search_gate.resolve_budget(request.get("depth", "standard"), request.get("budget"))
    for key, value in gate_result.get("budget", {}).items():
        if key in limits and key != "depth":
            if type(value) is not int or value < 0:
                raise ValueError("预算格式错误")
            limits[key] = min(limits[key], value)
    if type(per_page) is not int or not 1 <= per_page <= 5:
        raise ValueError("per_page 应为 1–5")
    if cache is None or project_scope is None:
        cache = MemorySearchCache()
    key = build_cache_key(project_scope if project_scope is not None else "ephemeral",
                          approved, request.get("constraints", {}), adapter_id, policy_version)

    def remaining():
        elapsed = clock() - start
        if elapsed < 0 or elapsed >= limits["seconds"]:
            raise _Partial("seconds 预算耗尽或时钟异常")
        return limits["seconds"] - elapsed

    def accept(candidate, index=None):
        proposed = items.copy()
        if index is None:
            proposed.append(candidate)
        else:
            proposed[index] = candidate
        size = _context_tokens(proposed)
        if size > limits["context_tokens"]:
            raise _Partial("context_tokens 预算不足")
        stats["estimated_context_tokens"] = size
        items[:] = proposed

    def fetch(url, *, allow_missing=False):
        timeout = remaining()
        if stats["estimated_context_tokens"] >= limits["context_tokens"]:
            raise _Partial("context_tokens 预算耗尽")
        if usage["external_requests"] >= limits["external_requests"]:
            raise _Partial("external_requests 预算耗尽")
        if transport is None:
            raise _Partial("未提供离线 transport")
        desc = dict(method="GET", url=url, allow_redirects=False, timeout=timeout,
                    max_bytes=MAX_BODY, headers={"Accept":"application/vnd.github+json",
                                                "User-Agent":"PikaScout-S4"})
        usage["external_requests"] += 1
        stats["external_requests"] += 1
        status, _, body = transport(desc)
        remaining()
        if 300 <= status < 400:
            raise _Partial(f"不可信重定向 HTTP {status}")
        if allow_missing and status == 404:
            return None
        if status != 200:
            raise _Partial(f"HTTP {status}")
        raw = body if isinstance(body, bytes) else (
            body.encode("utf8") if isinstance(body, str) else _encode(body))
        if len(raw) > MAX_BODY:
            raise _Partial("响应体超限")
        data = validate_contract.strict_loads(raw)
        if not isinstance(data, dict):
            raise _Partial("响应结构异常")
        return data

    def search():
        if not limits["max_queries"]:
            raise _Partial("max_queries 预算耗尽")
        stats["queries"] = 1
        seen = set()
        details = []
        for offset in range(0, 5, per_page):
            params = urlencode(dict(q=approved, per_page=per_page, page=1 + offset // per_page))
            data = fetch(SEARCH + "?" + params)
            rows = data["items"]
            if not isinstance(rows, list):
                raise _Partial("缺少结果列表")
            total = data.get("total_count", len(rows) + offset)
            if type(total) is not int or total < 0 or (not rows and total > offset):
                raise _Partial("结果数量异常")
            for row in rows[:min(per_page, 5-offset)]:
                rid = row["id"]
                if type(rid) is not int or not 0 < rid < 2**64:
                    raise _Partial("仓库 ID 异常")
                pin = _pin(row)
                identity = rid, pin
                if identity in seen:
                    continue
                seen.add(identity)
                if len(details) < 2:
                    details.append((len(items), row, pin))
                accept(_candidate(row, pin))
            if data.get("incomplete_results"):
                raise _Partial("GitHub 返回不完整结果")
            if offset + len(rows) >= total:
                break
            if len(rows) < per_page:
                raise _Partial("分页不完整")

        for index, row, pin in details:
            base = API + "/repos/" + row["full_name"]
            is_tag = "tag_name" in row
            ref = row.get("tag_name", row.get("default_branch"))
            if (not pin and isinstance(ref, str) and 0 < len(ref) <= 128
                    and not re.search(r"[\x00-\x1f\x7f-\x9f\\]|(?:^|/)\.{1,2}(?:/|$)", ref)):
                commit = fetch(base + "/commits/" + quote(ref, safe=""), allow_missing=is_tag)
                pin = _pin(commit or {})
                if not pin and not is_tag:
                    raise _Partial("缺少固定提交")
                if pin:
                    accept(_candidate(row, pin), index)
            elif not pin and ref and not is_tag:
                raise _Partial("分支异常")
            if pin:
                meta = fetch(base + "/license?" + urlencode({"ref": pin}), allow_missing=True)
                if meta is None:
                    candidate = _candidate(row, pin)
                    candidate["unknowns"].append("HTTP 404，仓库未提供可检测许可证")
                    accept(candidate, index)
                    continue
                license_info = meta.get("license") or {}
                spdx = license_info.get("spdx_id") if isinstance(license_info, dict) else None
                if (isinstance(spdx, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+-]{0,63}", spdx)
                        and spdx.upper() not in ("NOASSERTION", "OTHER", "NONE", "UNKNOWN", "NULL")
                        and not spdx.lower().startswith("licenseref-")):
                    accept(_candidate(row, pin, spdx), index)

    def merge_resolved():
        # 同一仓库的分支与已固定条目可能在展开后才出现相同 ID。
        unique = {}
        for candidate in items:
            cid = candidate["canonical_id"]
            if cid in unique:
                previous = unique[cid]
                previous["evidence"].extend(candidate["evidence"])
                if previous["license"] != candidate["license"]:
                    previous.update(license=None, license_status="unknown")
                    previous["unknowns"].append("待核目标路径 LICENSE 原文")
            else:
                unique[cid] = candidate
        items[:] = unique.values()
        if items:
            stats["estimated_context_tokens"] = _context_tokens(items)

    try:
        remaining()
        if limits["context_tokens"] == 0:
            raise _Partial("context_tokens 预算耗尽")
        cached = None
        if cache_enabled:
            try:
                cached = cache.get(key, start)
            except (OSError, ValueError) as exc:
                result["cache_errors"].append("读取缓存失败 " + type(exc).__name__)
        if cached is not None:
            result["cache_hit"] = True
            for candidate in cached:
                accept(candidate)
        else:
            try:
                search()
            finally:
                merge_resolved()
        remaining()
        result["confirmed_empty"] = not items
        writable = not isinstance(cache, FileSearchCache) or request.get("write_authorized", False) is True
        if cache_enabled and cached is None and writable:
            try:
                cache.put(key, start, items)
            except (OSError, ValueError) as exc:
                result["cache_errors"].append("写入缓存失败 " + type(exc).__name__)
    except (_Partial, TimeoutError, OSError, ValueError, KeyError, TypeError,
            AttributeError, RecursionError) as exc:
        if isinstance(exc, _Partial):
            reason = str(exc)
        elif isinstance(exc, TimeoutError):
            reason = "请求超时"
        elif isinstance(exc, OSError):
            reason = "传输 I/O 异常"
        else:
            reason = "离线响应格式错误"
        result.update(search_partial=True, partial_reason=reason, confirmed_empty=False)
        result["errors"].append(reason)
    stats["elapsed_seconds"] = max(0, clock() - start)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="S4 离线 JSON 回放")
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args(argv)
    data = validate_contract.read_json(args.fixture)
    stream = iter(data["responses"])

    def replay(_):
        row = next(stream, None)
        if row is None:
            raise _Partial("回放响应不足")
        return row

    result = run_public_search(data["request"], data["gate_result"], transport=replay)
    sys.stdout.buffer.write(_encode(result) + b"\n")
    return int(bool(result["errors"]))


if __name__ == "__main__":
    sys.exit(main())
