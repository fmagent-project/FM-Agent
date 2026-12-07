# 生成 Chisel 领域上下文

读取 `fm_agent/phases.json`、分配给 phase 1 的 Scala 源码和 `fm_agent/chip_analysis/handoff_snapshot.json`。用快照核对实际 RTL 模块、父子实例关系和 Scala 类映射，包括动态或工厂构造的子模块。如提供了端口与配置摘要，一并读取 `fm_agent/spec_prompts/domain_context/user_knowledge/` 下的 Markdown，尤其是 `fmagent_ports_summary.md`。

在 `fm_agent/spec_prompts/domain_context/` 生成两份中文文件。保留模块、端口、参数和类名的原始拼写。

- `engine_overview.txt` 概述 DUT 实例树中的父子关系、数据流、时钟与复位、共享协议及其约束。
- `phase_01_types.txt` 按实例对应的 Scala 类记录模块接口及相关声明、展开时配置对端口或功能的影响、直接依赖的接口约束，以及有据可查的运行时握手、时序和复位行为。

以实际配置摘要核对展开后的接口，区分展开逻辑与运行时行为。标明无法确认的事实，省略内部控制 FSM 运转描述。严禁运行 `sbt`、`mill`、`firtool`、Chisel 生成器或仿真器，严禁修改项目源码、`fm_agent/phases.json` 或交接快照。
