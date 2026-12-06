# 批量生成模块分析

阅读指令指定的批次提示词和 `fm_agent/spec_prompts/system_prompt.md`。对列表中每个模块，查阅抽取源码、领域上下文和传入的调用方约束，以抽取文件的文件名主干命名，在其所在目录保存 `_analysis.md` 和 `_constraints.md`。

检查分析卡片的五个必备章节、父约束回应及约束清单的 `# Submodule:` 条目或 `(no submodules)` 标记。重试时修复校验反馈中的所有问题。禁止修改源码、描述内部控制 FSM 或使用 FG/FC/CK 标签。
