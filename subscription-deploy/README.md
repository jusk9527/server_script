# 私有 HTTPS 订阅发布（EdgeOne Makers）
无需额外购买 VPS。部署成功后 Clash / Mihomo 客户端直接粘贴 HTTPS URL，自动读取最新通过检测的 YAML。订阅不会进入公开 Git 仓库或公开 Actions 产物。只发布用户有权使用的节点配置。

## 1. 发布端
在 [EdgeOne Makers](https://pages.edgeone.ai/) 登录自己的账号，新建项目，将本仓库本分支的 `subscription-deploy` 目录作为项目根目录，构建方式选择无框架 / 无构建，静态输出目录 `public`。其中 `edge-functions/api/subscription.js` 是订阅 API。
创建 KV 命名空间并绑定变量名 `SUBS_KV`。在生产环境设置两个互不相同、至少 32 字符的随机环境变量：`SUB_READ_TOKEN` 和 `SUB_WRITE_TOKEN`。不要提交到仓库。部署并绑定自己的 HTTPS 域名。平台默认预览域名可能有访问时限；中国大陆加速区使用自定义域名需要备案，参见 [域名管理](https://pages.edgeone.ai/document/domain-overview)。必须遵守平台条款与当地规定。

## 2. GitHub Actions
在此测试仓库的 Settings → Secrets and variables → Actions 的 Secrets 中设置：
- `SUB_ENDPOINT`：部署后的 HTTPS 地址（路径为 /api/subscription，无查询参数）
- `SUB_WRITE_TOKEN`：与托管端写入密钥一致
- `SUB_READ_TOKEN`：与托管端读取密钥一致

确认目标和数据使用权限后再在 Variables 添加 `SUBSCRIPTION_PUBLISH_ENABLED=true`。下一次成功的 Runner 验证将上传并逐字节下载校验两个 YAML 文件，失败不会覆盖有效配置；超过 3 小时未更新则拒绝提供旧配置。此隔离分支通过 push 触发测试；要每小时运行需将调度放在专用仓库默认分支或经授权配置独立调度。

## 3. 导入 Clash
下列仅为格式占位示例，不是真实可访问链接。把 DOMAIN、TOKEN 替换成自己的 HTTPS 域名和读取密钥。
- `https://DOMAIN/api/subscription?token=TOKEN&format=clash`
- `https://DOMAIN/api/subscription?token=TOKEN&format=provider`

Clash/Clash Verge Rev 的配置订阅选第一个。读取密钥相当于密码，不把完整链接写入公开 README，不转发给他人。实际发布后可在私有交付渠道提供完整链接；README 只写入口、不带密码。中国大陆访问必须在实际客户端的网络上测试。

## 4. 本地测试
```bash
cd subscription-deploy
npm test
python3 -m unittest discover -s tests -v
```
本地 4 个端点单测、1 个上传校验测试通过；测试使用内存 KV 和无真实认证数据的夹具，不代表已上线、已通过大陆连通性验证。
