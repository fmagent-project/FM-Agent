# 批量生成模块分析

阅读指令指定的批次提示词和 `fm_agent/spec_prompts/system_prompt.md`。对列表中每个模块，查阅抽取源码、领域上下文和传入的调用方约束，以抽取文件的文件名主干命名，在其所在目录保存 `_analysis.md` 和 `_constraints.md`。

逐个模块对照 `fm_agent/spec_prompts/phase_01_topdown_layers.json` 的 `all_callees`，必要时用 `fm_agent/chip_analysis/handoff_snapshot.json` 核对实例与 Scala 类。两份 JSON 均只读。动态或工厂构造的直接子模块同样须有 `# Submodule: <ExactDeclaredName>` 条目；仅为本批次具备产物资格的硬件模块生成独立文件。

检查分析卡片的五个必备章节、父约束回应及约束清单的 `# Submodule:` 条目或 `(no submodules)` 标记。重试时修复校验反馈中的所有问题。禁止修改源码、描述内部控制 FSM 或使用 FG/FC/CK 标签。
