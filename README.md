# Clash Node Pool · 实测分支

本分支用于 GitHub Actions 公网节点验证，不修改旧仓库 master。

## 在线订阅

| 类型 | 状态 |
|---|---|
| Clash / Mihomo 全量配置 | 尚未发布：等待部署用户可控制、从国内实测可访问的 HTTPS 订阅服务 |
| Proxy Provider | 同上 |
| [最新检测结果](https://github.com/jusk9527/server_script/actions/runs/52782380941) | 2026-12-30 23:37 北京时间，116 个节点通过 |

此处尚无可导入客户端的真实订阅 URL。GitHub Actions 的匿名报告不是订阅，且不能保证 GitHub Raw 在中国大陆可达。

## 每日更新与首次公网验收

273 条原始记录 → 31 条静态剔除 → 242 条逐节点检测 → 116 条通过（126 条失败）。中位延迟 497ms，检测阶段约 33 秒。每个合格节点连续三次独立 HTTPS 请求须证书验证成功、返回 204 和空响应、延迟不超过 2 秒。

## 本地使用

```bash
python3 -m pip install -r requirements.txt
python3 -m unittest discover -s tests -v
python3 pipeline.py --core /path/to/mihomo --output out --workers 24
```

仅在隔离网络运行。成功后生成 `out/clash.yaml`（Clash/Mihomo 本地配置）、`out/provider.yaml`（代理提供者）、`out/health.json`（匿名检测统计）。本地导入前先审阅配置。公开测试流水线仅上传匿名统计，不上传第三方节点凭据；不能证明节点在中国大陆的连通性。

## 免域名公开入口（上游引用测试版）

- CDN：`https://cdn.jsdelivr.net/gh/jusk9527/server_script@clash-runner-test/subscriptions/upstream-provider.yaml`
- Raw：`https://raw.githubusercontent.com/jusk9527/server_script/clash-runner-test/subscriptions/upstream-provider.yaml`

这是本仓库生成的上游引用配置，只引用三个作者公开提供的 YAML CDN 链接；不复制节点账号、密码，不等于 Runner 的 116 节点验收结果。上游引用版客户端每小时自行刷新，每 5 分钟健康检查，默认 REJECT，用户审阅后才主动选择测试节点。不能保证未来上游内容、节点安全性或中国大陆可达性。不用于敏感流量。

## 在线订阅发布功能

已加入可部署的 [EdgeOne Makers HTTPS 订阅服务](subscription-deploy/README.md) 和 Runner 发布/回读校验，未配置发布服务或密钥时不会公开上传节点。当前尚未上线，不应把 URL 模板视为真实订阅。

上游作者提供的国内访问候选（不是本项目清洗结果）：[Clash YAML](https://cdn.jsdelivr.net/gh/haiwanai/free-nodes@main/sub.yaml)，见 [上游说明](https://github.com/haiwanai/free-nodes#订阅地址)。国内连通性待实测。

## 下一步：实际发布

- 发布端使用用户控制的、具有 HTTPS 和访问控制的国内可达服务，不依赖客户端直接连接 GitHub。
- 仅发布完成清洗和检测且有权使用的配置；每次成功后原子更新文件，失败不覆盖上一份有效配置。
- 用国内实际连接检查订阅返回 200、可解析且客户端可导入，然后把已验证的订阅 URL 写入本节。
- 本分支仅为 push 触发测试；计划每天北京时间 08:17 由独立调度更新 `daily-run.json` 触发一次，保持 master 不变。候选来源从 4 增至 11，实际可用量以新 Runner 匿名报告为准。
