# Arc Revive

[English](README.md) | 简体中文

让停服后的 **Arc 浏览器（macOS）** 继续可用——通过本地或自建登录服务，绕过 `Thank you for using Arc` 关停锁页。

> 当前支持 **Apple Silicon (`arm64`) / Arc `1.178.2`**（偏移表见 [`client/1.178.2.json`](client/1.178.2.json)）。

---

## 使用步骤

### 1. 填写 `config.yaml`

```bash
cp config.yaml.example config.yaml
```

编辑 `config.yaml`：

```yaml
auth_url: http://127.0.0.1:9099   # 本机 Docker，或自建 HTTPS 如 https://<arc.example.com>（域名+端口 ≤ 19 字符）
email: <example@example.com>      # 登录邮箱
password: ""                      # 留空自动生成 32 位随机密码并打印
display_name: <example>           # 显示昵称
sign_identity: ""                 # 留空默认 ad-hoc 签名，或填 "<Apple Development: ...>"
```

### 2. 启动验证服务并建号

```bash
./setup-server.sh
```

### 3. 修复并重签本机 Arc.app

```bash
# 退出 Arc → 备份原版到桌面 ~/Desktop/Arc.app.backup → 打补丁 → 重签 → 校验 → 拉起 Arc
./setup-client.sh
```

### 4. 登录

在弹出的 Arc 登录页填入 `config.yaml` 中的邮箱和密码登录即可。

---

## 补丁内容

- **Auth 重定向**：将 Firebase 登录与 Token 刷新请求重定向到自建服务。
- **Keychain 兼容**：改用系统默认钥匙串保存登录凭证，避免重签后因缺少官方权限报错。
- **绕过关停锁**：关闭底部横幅与强制登出，并将内置关停年份改为 `9999`。
- **修复设置闪退**：跳过 CloudKit 初始化，避免重签后打开设置页闪退。

---

## 免责声明

仅供个人保留本地数据与学习研究，不分发任何 Arc 二进制文件或专有资源。

## License

[MIT](LICENSE)
