# PikaScout 契约速查（v0.1.0）

对应 `references/schema.json`（与仓级 `contracts/v0.1/schema.json` 同步），校验脚本见 `../scripts/validate_contract.py`。

## 一、核心边界

### 1. 动作与状态

| `action` | `selected_id` | 许可与边界 |
|---|---|---|
| `use` / `wrap` / `adapt` | 必填（唯一存在于 `candidates`） | 选中项及所有 `alternatives` 须 `license_status == verified` 且 `license` 非 `null` |
| `reference` | 必填（指向规范/参考候选） | 仅参考思路/规范，**不授予复制权**；`next_test` 须写明独立实现并按规范验收 |
| `build` / `defer` | 必须为 `null` | `build` 为无特定参考独立实现；`defer` 仅用于非 `ready` 状态 |

| `status` | 条件 | `action` | `missing_evidence` | `external_requests` |
|---|---|---|---|---|
| `ready` | 证据充分、硬约束全通过（仅表示可建议，非自动安装） | 禁 `defer` | 0 条 | 0 或 >0（已批） |
| `needs_approval` | 已确认本地缺口，`ask` 且 `approved_query` 为 `null` | 必 `defer` | >=1 条 | **必为 0** |
| `blocked` | 清单失败、缺测试、许可 `unknown`/`conflict` 或 `offline` 受限 | 必 `defer` | >=1 条 | 0（或此前合法数） |
| `partial` | 已批（`ask` 且 `approved_query` 非空）但超时/限流/超预算 | 必 `defer` | >=1 条 | >=0 |

### 2. 版本、类型与权限
- **命名与版本**：字段 `snake_case`，枚举全小写，不自动纠正旧大写或 `FORK`。`schema_version` 须为 `0.<minor>=1.<patch>`；`0.1.x` 拒收未知字段，`0.2.x+` 忽略未知可选字段但不扩权。
- **严格语法**：拒重复键、非有限数、空白 `text`、`bool`/`uint` 混用；省略按 `defaults` 补齐，显式 `null` 不取默认。
- **关联与追溯**：`Request.task_id == Decision.task_id`；若有 `Outcome`，`Outcome.decision_id == Decision.decision_id`。`candidates[].canonical_id` 唯一；`selected_id` 与 `alternatives[]` 互异且每项至少 1 条 `evidence`。
- **权限分离**：默认 `write_authorized=false` 零写入；`network_policy` 仅 `offline`/`ask`，**禁 `trusted`**；`usage.unauthorized_search` 必为 `false`；`external_requests > 0` 必有 `ask` + 非空 `approved_query`。`share_scope`（`none`/`project_only`/`sanitized_approved`）不触发写入或外发。

## 二、短卡固定中文映射

- `status`：`ready`→`可直接按建议推进`、`needs_approval`→`需要你先批准外搜`、`blocked`→`信息不全，暂时卡住`、`partial`→`外搜未跑完，先暂缓`
- `action`：`use`→`直接复用`、`wrap`→`封装后复用`、`adapt`→`微调后复用`、`reference`→`参考思路后自己写（不可直接抄代码）`、`build`→`自己从头写`、`defer`→`先暂缓`
- `kind`：`local`→`本项目已有代码`、`skill`→`已有 Skill`、`library`→`第三方库`、`framework`→`框架`、`template`→`模板`、`repository`→`公开仓库`、`module`→`子模块`、`mcp`→`MCP 工具`
- `license_status`：`verified`→`协议已核清`、`unknown`→`协议不明（暂不可直接采用）`、`conflict`→`协议冲突（不可采用）`

## 三、记账、缓存与 Outcome 回填

- `scout_runner.py` 串联 S2→S3→至多一次 S4→S5→S1，记录 5 阶段耗时、请求数与来源；S4 按 `(utf8_bytes + 3) // 4` 估算 Token（空列表计 `0`），宿主模型用量未测。
- `outcome_template` 保留 `schema_version`、`decision_id`、`staged_cost`；人工补全 `environment_summary`、`actual_choice`、`test_evidence`、`human_intervention`、`rollback_reason`（可 `null`）与带时区 `reviewed_at`（默认 `share_scope=none`），经 `validate_outcome` 校验后仅在授权且指定绝对目录时落盘。未验收不计复用事件。
- 缓存清理仅删识别出的 `pikascout-s2.json` 与 `pikascout-s4.json`；无 Python 时退回纯 Skill 本地分析，不得声称通过脚本校验。
