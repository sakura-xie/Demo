# 云计算安全文件存储系统 - 一键 Docker 部署
FROM python:3.12-slim

WORKDIR /app

# 依赖
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 应用代码
COPY app/ ./app/

# 数据目录（挂载 volume 持久化）
RUN mkdir -p /app/data /app/data/uploads

# 启动：先初始化数据库再启动服务
CMD python -m app.init_db && uvicorn app.main:app --host 0.0.0.0 --port 8000
