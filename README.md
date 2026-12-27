# PikaScout Skill

手动触发的只读单能力复用决策 Skill（Scout）：在写代码或引入依赖前，先查本地代码、测试与清单，仅在确认缺口且经人工批准脱敏词后申请公开外搜，不自动安装依赖或改动业务文件。

## 下载通道

### 方式一：直接下载压缩包（推荐）

前往 [Releases · v0.1.0](https://github.com/kunrinshi/PikaScout/releases/tag/v0.1.0) 下载 `pikascoutV01.zip`：

- 直接下载链接：https://github.com/kunrinshi/PikaScout/releases/download/v0.1.0/pikascoutV01.zip
- 或使用 GitHub CLI 下载：
  ```bash
  gh release download v0.1.0 -R kunrinshi/PikaScout -p "pikascoutV01.zip"
  ```

### 方式二：Git 克隆

```bash
git clone https://github.com/kunrinshi/PikaScout.git
```

## 安装使用

将解压后的 `pikascout/` 文件夹（包含 `SKILL.md`、`references/`、`scripts/`）复制到你的 Agent 宿主对应的 `skills/` 目录即可：

- **Antigravity / Gemini**：`~/.gemini/config/skills/pikascout`
- **Claude Code**：`~/.claude/skills/pikascout`
- **Codex**：`~/.codex/skills/pikascout`

> 运行 `scripts/` 下的本地分析脚本推荐使用 Python 3.11+（仅用标准库，无需安装第三方依赖）；无 Python 时会自动退化为纯 Skill 本地分析。

## 目录结构

```text
pikascout/
├── SKILL.md
├── references/
│   ├── contract-summary.md
│   └── schema.json
└── scripts/
    ├── decision_engine.py
    ├── local_discovery.py
    ├── public_search.py
    ├── scout_runner.py
    ├── search_gate.py
    └── validate_contract.py
```
