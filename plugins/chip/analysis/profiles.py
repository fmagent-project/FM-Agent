"""Chisel Profile for lightweight Chinese analysis artifacts."""

from typing import Sequence

from src.specification import (
    ArtifactPair,
    BatchPromptContext,
    GenerationPromptContext,
    PromptBundle,
    PromptContract,
    SpecificationProfile,
)

from .readers import ANALYSIS_CONSTRAINTS_READER, ANALYSIS_SELF_READER
from .validation import ANALYSIS_HEADINGS, validate_analysis_artifacts


class ChipAnalysisPromptContract:
    def batch_output_section(self, context: BatchPromptContext) -> Sequence[str]:
        return (
            "## 产物格式",
            "",
            "以抽取文件的文件名主干命名，在同一目录保存两份中文 Markdown。",
            f"- 分析卡片命名示例为 `{context.self_artifact_name}`。",
            f"- 约束清单命名示例为 `{context.dependency_artifact_name}`。",
            "",
            "分析卡片须包含以下五个二级标题，每节都要有正文。",
            *(f"- `## {title}`" for title in ANALYSIS_HEADINGS),
            "",
            "逐条回应上游父约束，标明 `满足`、`冲突` 或 `待核实`，并引用源码行号。"
            "顶层填写 `（顶层模块，无父约束）`。",
            "同层环内的模块在本轮收不到同层调用方刚生成的父约束，"
            "涉及这些依赖时可在 `## 父约束回应` 或 `## 待核实项` 标明 `待核实`。",
            "逐个模块读取 `fm_agent/spec_prompts/phase_01_topdown_layers.json` 的 `all_callees`，"
            "必要时对照 `fm_agent/chip_analysis/handoff_snapshot.json` 核实实例对应的 Scala 类。两份 JSON 均只读。",
            "动态或工厂构造的直接子模块即使未在父模块源码中具名，也须列入约束。"
            "只为本批次中具备产物资格的硬件模块生成独立文件。",
            "每个已知直接依赖默认使用一个 `# Submodule: <ExactDeclaredName>` 节。"
            "同一父模块有多个直接硬件子模块共享短名或声明名时，"
            "对这些子模块分别使用 `phase_01_topdown_layers.json` 中的完整抽取名作为标题。"
            "写明调用方要求。没有已知直接依赖时只写 `(no submodules)`。",
            "只写端口、事务和可观测事件所体现的行为，省略内部控制 FSM，"
            "无需 FG/FC/CK 标签。禁止修改源码。",
        )

    def generation_instruction(self, context: GenerationPromptContext) -> str:
        prompt_paths = f"阅读 `{context.batch_prompt_rel}` 和 `{context.system_prompt_rel}`。"
        artifacts = f"`{context.self_artifact_suffix}` 和 `{context.dependency_artifact_suffix}`"
        if context.attempt == 1:
            return f"{prompt_paths}为批次中每个模块生成并保存相邻的 {artifacts} 文件。"
        return (
            f"{prompt_paths}逐个检查模块的 {artifacts} 文件，修复校验反馈中的所有问题。"
            "两份文件均已通过校验的模块可跳过。"
        )


CHIP_ANALYSIS_PROMPT_CONTRACT: PromptContract = ChipAnalysisPromptContract()

ANALYSIS_ARTIFACTS = ArtifactPair(
    self_suffix="_analysis.md",
    dependency_suffix="_constraints.md",
    append_to_filename=False,
)

ANALYSIS_PROMPTS = PromptBundle(
    phase_plan="prompts/workflow_generate_phases.md",
    domain_context="prompts/workflow_generate_domain_context.md",
    system="prompts/system_prompt.md",
    batch_workflow="prompts/workflow_spec_step4_batch.md",
)

CHIP_ANALYSIS_PROFILE = SpecificationProfile(
    id="chip-analysis-chisel",
    schema_version="V1",
    artifacts=ANALYSIS_ARTIFACTS,
    prompts=ANALYSIS_PROMPTS,
    languages=("chisel",),
    validator=validate_analysis_artifacts,
    self_spec_reader=ANALYSIS_SELF_READER,
    dependency_reader=ANALYSIS_CONSTRAINTS_READER,
    enable_reasoning=False,
    prompt_contract=CHIP_ANALYSIS_PROMPT_CONTRACT,
)
