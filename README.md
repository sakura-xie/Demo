# 云计算安全文件存储系统（毕业设计）- Python/FastAPI

基于 FastAPI 的云盘式文件存储系统，具备服务端文件加密、用户隔离、文件分享与预览、审计日志、断点续传及可扩展存储架构，适用于毕业设计或小型部署。

---

## 功能概览

| 模块 | 功能 |
|------|------|
| **首页** | 登录态展示、导航 |
| **认证** | 用户注册 / 登录 / 退出（Cookie 会话） |
| **用户管理**（管理员） | 用户列表、禁用/启用、重置密码 |
| **文件管理** | 上传、列表、下载、删除、预览、分享（按用户隔离） |
| **文件分享** | 带签名链接、有效期、可选提取码、最大下载次数 |
| **文件预览** | 图片 / PDF / TXT 浏览器内直接预览（无需下载） |
| **审计日志**（管理员） | 上传/下载/删除/分享下载的操作者、文件、时间、源 IP |
| **大文件上传** | 断点续传（分片上传，中断后可续传） |
| **前端交互** | 普通上传与断点续传均支持进度条 |
| **帮助** | 帮助文档页面 |

---

## 加密与安全设计

### 1. 服务端文件加密（AES-GCM）

- **算法**：AES-256-GCM（认证加密，防篡改）。
- **流程**：
  - 上传：分块读取 → 使用 `hashlib.update()` 分块计算明文 SHA256（大文件不一次性读入内存）→ AES-GCM 加密 → 落盘格式为 `IV(12 字节) + 密文(含 Tag)`。
  - 下载：读存储 → AES-GCM 解密 → 返回明文；解密失败时按“未加密旧文件”原样返回（兼容历史数据）。
- **密钥**：由配置中的 `secret_key` 经 SHA256 派生为 32 字节 AES 密钥。生产环境建议使用独立环境变量（如 `APP_SECRET_KEY`）或 KMS/HSM。

### 2. 密码与会话安全

- **密码**：bcrypt 哈希存储，不存明文。
- **会话**：Cookie 中存放经 `itsdangerous` 签名的 session token（含 `user_id`），防伪造。

### 3. 完整性

- 上传时对**明文**分块计算 SHA256，写入 `files.sha256`，用于后续校验或审计；落盘为密文。

---

## 系统架构

```
┌─────────────────────────────────────────────────────────────────┐
│  Web 层 (FastAPI + Jinja2)                                       │
│  路由、模板、静态资源、Cookie 会话                                 │
└─────────────────────────────┬───────────────────────────────────┘
                              │
┌─────────────────────────────▼───────────────────────────────────┐
│  认证层 (auth)  │  require_user / require_admin                   │
│  Session Token → User                                             │
└─────────────────────────────┬───────────────────────────────────┘
                              │
┌─────────────────────────────▼───────────────────────────────────┐
│  业务层 (main)                                                    │
│  上传：分块读 → SHA256(update) + 加密 → storage.write_content    │
│  下载/预览：storage.read_content → 解密 → 响应（正确 Content-Type）│
│  分享：share_token 签名/校验；审计：audit.log_audit                │
└──┬──────────┬──────────┬──────────────┬─────────────────────────┘
   │          │          │              │
   ▼          ▼          ▼              ▼
┌──────┐ ┌─────────┐ ┌─────────┐ ┌──────────────────┐
│crypto│ │ storage │ │  audit  │ │ share_token      │
│AES   │ │ Backend │ │ 日志与  │ │ 签名分享链接      │
│GCM   │ │Local/   │ │ 源 IP   │ │                  │
└──────┘ │MinIO/   │ └─────────┘ └──────────────────┘
         │OSS/S3   │
         └────┬────┘
              │
┌─────────────▼───────────────────────────────────────────────────┐
│  数据层 (db + models)                                             │
│  User、FileObject、ShareRecord、UploadSession、AuditLog           │
└──────────────────────────────────────────────────────────────────┘
```

### 模块说明

| 模块 / 文件 | 职责 |
|-------------|------|
| `main.py` | FastAPI 应用、路由、上传/下载/预览/分享/断点续传、审计埋点 |
| `auth.py` | 会话 token 生成与校验、当前用户解析 |
| `security.py` | 密码 bcrypt 哈希与校验 |
| `crypto.py` | 文件 AES-GCM 加解密、密钥派生 |
| `storage.py` | 存储抽象 `StorageBackend`，`write_content`/`read_content`；实现 LocalStorage、MinIO、OSS、S3 |
| `share_token.py` | 分享链接带签名 Token（itsdangerous），含过期校验 |
| `audit.py` | 获取客户端 IP、写入审计日志（upload/download/delete/share_download） |
| `config.py` | 配置（含 storage_backend、upload_tmp_root、各存储密钥等），支持 `APP_` 环境变量 |
| `models.py` | User、FileObject、ShareRecord、UploadSession、AuditLog |
| `db.py` | 数据库引擎与会话 |

### 存储扩展

- `StorageBackend` 提供 `allocate_path`、`write_content`、`read_content`、`delete`。
- 可通过 `storage_backend` 切换：`local`、`minio`、`oss`、`s3`，加密在应用侧完成后再写入存储。

---

## 主要功能说明

### 文件分享

- 创建分享：设置有效期（小时）、可选提取码、最大下载次数；生成带签名的链接（不可伪造、含过期信息）。
- 访问：打开链接后，若需提取码则输入后下载/预览；支持 `/share/{token}/download` 与 `/share/{token}/preview`。
- 数据表：`share_records`（file_id、owner_id、expires_at、extraction_code_hash 等）。

### 文件预览

- 支持类型：图片（image/*）、PDF（application/pdf）、纯文本（text/plain）。
- 后端解密后以正确 `Content-Type`（含 `text/plain; charset=utf-8`）和 `Content-Disposition: inline` 返回，浏览器内直接打开。
- 登录用户：`/files/{id}/preview`；分享链接：`/share/{token}/preview`（可选提取码）。

### 审计日志

- 记录操作：upload、download、delete、share_download；字段含 user_id、username、action、file_id、file_name、ip_address、created_at。
- 存储：独立表 `audit_log`。管理员在「审计日志」页查看最近 500 条。

### 断点续传

- 大文件按分片（默认 2MB）上传；支持查询已传分片并只传缺失分片。
- 接口：`POST /files/upload/init`、`GET /files/upload/status`、`POST /files/upload/chunk`、`POST /files/upload/complete`。
- 前端用 localStorage 记住未完成会话，再次选择同一文件可续传。合并时服务端分块计算 SHA256 并加密写入存储。
- 临时分片目录：`upload_tmp_root`（默认 `./data/uploads/_tmp`）。

### 上传进度条

- 普通上传：通过 XHR 的 `upload.onprogress` 显示上传百分比或已上传大小。
- 断点续传：按已上传分片数量更新进度条与状态文案。

---

## 环境要求

- Windows 10/11
- Python 3.10+（建议 3.11/3.12）

---

## 运行步骤

在项目根目录（本 README 同级）执行：

```bash
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
python -m app.init_db
uvicorn app.main:app --reload
```

浏览器访问：

- `http://127.0.0.1:8000/`

---

## Docker 一键部署

在项目根目录执行：

```bash
docker compose up -d --build
```

- 访问：`http://127.0.0.1:8000/`
- 数据持久化在 Docker 卷 `app-data`（数据库与本地存储文件）
- 配置可通过环境变量覆盖（前缀 `APP_`），例如：
  - `APP_SECRET_KEY`：生产环境务必修改
  - `APP_STORAGE_BACKEND=minio`：需在 `docker-compose.yml` 中取消注释 `minio` 服务及 `APP_MINIO_*`、`depends_on: minio`

---

## 默认管理员账号

初始化数据库后会创建默认管理员：

- 用户名：`admin`
- 密码：`admin123`

首次登录后建议在「用户管理」中修改密码。

---

## 数据与文件存储位置

| 类型 | 路径或说明 |
|------|------------|
| SQLite 数据库 | `./data/app.db`（含 users、files、share_records、upload_sessions、audit_log） |
| 用户文件（已加密） | 由存储后端决定，见下方「存储后端配置」 |
| 断点续传临时分片 | `./data/uploads/_tmp`（可由 `APP_UPLOAD_TMP_ROOT` 配置） |

---

## 存储后端配置

在 `app/config.py` 或环境变量中通过 `storage_backend` 切换，可选：`local`（默认）、`minio`、`oss`、`s3`。对象存储中文件按 `{user_id}/{object_name}` 隔离。环境变量前缀 `APP_`（如 `APP_STORAGE_BACKEND=minio`），Docker 与 `.env` 部署时可直接使用。

| 后端 | 说明 | 主要配置项 |
|------|------|------------|
| **local** | 本地磁盘 | `upload_root`（默认 `./data/uploads`） |
| **minio** | MinIO 私有化 / S3 兼容 | `minio_endpoint`、`minio_bucket`、`minio_access_key`、`minio_secret_key`、`minio_secure` |
| **oss** | 阿里云 OSS | `oss_endpoint`、`oss_bucket`、`oss_access_key_id`、`oss_access_key_secret` |
| **s3** | AWS S3 或兼容端点 | `s3_region`、`s3_bucket`、`s3_access_key_id`、`s3_secret_access_key`；可选 `s3_endpoint_url` |

---

## 后续可扩展方向

- 存储配额、单用户容量限制
- 文件版本管理、历史版本恢复
- 使用独立密钥（环境变量或 KMS）管理 AES 加密密钥
- 定时清理过期分享与未完成上传会话（`upload_sessions`、`_tmp` 目录）
