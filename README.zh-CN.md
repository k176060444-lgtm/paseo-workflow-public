# Paseo Workflow Controller：离线参考版

这个控制器把编码、独立审查、测试和流程审计分开，并把每份测试回执、决策和对应的 Git 提交关联起来。示例使用真正的 Git 隔离工作树、SQLite 账本与 Node 测试，但模型回复和远程审查节点均为模拟。无需安装依赖，无需账号，不调用付费模型。

准备 Node.js 24 和 Git，在仓库根目录运行：

```sh
npm run inspect
npm run demo
npm run check
npm test
```

- `inspect` 校验随附示例中的九个本地角色模型占位符及三层验收命令，不执行命令。
- `demo` 在临时仓库内跑一次规划、驳回重写、开发、双审、测试、整改和关闭，输出 Gate A/B 及零次真实模型调用的结果。
- `npm test` 运行本版的离线测试集；它不是原内部项目的全部测试。
- 发布版本不附带个人节点、账号、聊天插件、真实连接配置、审计包或 Git 历史。CLI 不提供生产执行入口；保留的适配器代码不代表线上验证通过。

## 许可证

本项目采用 [MIT License](LICENSE)。package.json 中的 private 标记仅用于防止误发布至 npm，不限制按 MIT 许可证分发源代码。Paseo 及其 SDK 为独立上游组件，本版不分发第三方依赖。
