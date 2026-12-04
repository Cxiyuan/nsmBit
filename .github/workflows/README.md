# GitHub Actions CI

当前技术栈未确定，**没有启用任何工作流**。

## 为什么不先放一个 ci.yml

一个不装依赖、不跑测试、只 `echo` 的流水线会永远变绿，属于“假门禁”，违反项目纪律。真实 CI 必须能因为代码/测试问题变红。

## 确定技术栈后怎么做

由测试智能体创建 `.github/workflows/ci.yml`，至少包含：

- 触发：`pull_request`、push `main`、必要的 `workflow_dispatch`。
- 作业：安装依赖、lint/类型检查、单元测试、集成测试、构建。
- 必需检查：PR 必须通过上述作业才能合并。
- 失败可见：失败日志、测试报告、覆盖率作为产物上传。
- 最小权限：默认 `contents: read`；按需声明其他权限；fork PR 不暴露 secrets。
- 超时与并发：每个作业有 `timeout-minutes`；`concurrency` 取消过期运行。
- 禁止 `continue-on-error`、`|| true`、跳过测试、降低覆盖率等掩盖失败的手段。

## 模板（仅供确定技术栈后填写，不要直接启用空跑版本）

```yaml
name: CI

on:
  pull_request:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: true

jobs:
  quality:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v4

      # TODO: 按技术栈安装依赖
      # - uses: actions/setup-node@v4
      #   with:
      #     node-version: 22
      # - run: npm ci

      # TODO: lint / 类型检查
      # - run: npm run lint

      # TODO: 测试
      # - run: npm test

      # TODO: 构建
      # - run: npm run build
```

填入真实命令前，不要把本模板复制成 `ci.yml`；空跑通过不算 CI。
