import os
import tempfile
import uuid
from datetime import datetime, timedelta
from pathlib import Path
import hashlib

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.auth import get_current_user, make_session_token
from app.config import settings
from app.db import get_db
from app.models import AuditLog, FileObject, User, ShareRecord, UploadSession
from app.security import hash_password, verify_password
from app.storage import get_storage
from app.crypto import encrypt_bytes, decrypt_bytes
from app.share_token import make_share_token, read_share_token
from app.audit import log_audit


app = FastAPI(title="云计算安全文件存储系统")

BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

static_dir = BASE_DIR / "static"
os.makedirs(static_dir, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

SESSION_COOKIE = "session"
storage = get_storage()


def ctx(request: Request, user: User | None, **kwargs):
    return {"request": request, "user": user, "now": datetime.now(), **kwargs}


def require_user(user: User | None) -> User:
    if not user:
        raise HTTPException(status_code=401, detail="未登录")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="账号已被禁用")
    return user


def require_admin(user: User | None) -> User:
    u = require_user(user)
    if not u.is_admin:
        raise HTTPException(status_code=403, detail="需要管理员权限")
    return u


def current_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    token = request.cookies.get(SESSION_COOKIE)
    return get_current_user(db, token)


@app.get("/", response_class=HTMLResponse)
def home(request: Request, user: User | None = Depends(current_user)):
    return templates.TemplateResponse("home.html", ctx(request, user))


@app.get("/help", response_class=HTMLResponse)
def help_page(request: Request, user: User | None = Depends(current_user)):
    return templates.TemplateResponse("help.html", ctx(request, user))


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, user: User | None = Depends(current_user)):
    if user:
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse("login.html", ctx(request, user))


@app.post("/login")
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.username == username).first()
    if not user or not verify_password(password, user.password_hash):
        return templates.TemplateResponse(
            "login.html",
            ctx(request, None, error="用户名或密码错误"),
            status_code=400,
        )
    if not user.is_active:
        return templates.TemplateResponse(
            "login.html",
            ctx(request, None, error="账号已被禁用"),
            status_code=403,
        )
    resp = RedirectResponse(url="/", status_code=303)
    resp.set_cookie(
        key=SESSION_COOKIE,
        value=make_session_token(user.id),
        httponly=True,
        samesite="lax",
    )
    return resp


@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request, user: User | None = Depends(current_user)):
    if user:
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse("register.html", ctx(request, user))


@app.post("/register")
def register(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    password2: str = Form(...),
    db: Session = Depends(get_db),
):
    username = username.strip()
    if not (3 <= len(username) <= 20):
        return templates.TemplateResponse(
            "register.html",
            ctx(request, None, error="用户名长度需为 3-20"),
            status_code=400,
        )
    if password != password2:
        return templates.TemplateResponse(
            "register.html",
            ctx(request, None, error="两次密码不一致"),
            status_code=400,
        )
    if len(password) < 6:
        return templates.TemplateResponse(
            "register.html",
            ctx(request, None, error="密码至少 6 位"),
            status_code=400,
        )
    exists = db.query(User).filter(User.username == username).first()
    if exists:
        return templates.TemplateResponse(
            "register.html",
            ctx(request, None, error="用户名已存在"),
            status_code=400,
        )
    u = User(username=username, password_hash=hash_password(password), is_admin=False, is_active=True)
    db.add(u)
    db.commit()
    resp = RedirectResponse(url="/", status_code=303)
    resp.set_cookie(
        key=SESSION_COOKIE,
        value=make_session_token(u.id),
        httponly=True,
        samesite="lax",
    )
    return resp


@app.post("/logout")
def logout():
    resp = RedirectResponse(url="/", status_code=303)
    resp.delete_cookie(SESSION_COOKIE)
    return resp


@app.get("/admin/users", response_class=HTMLResponse)
def admin_users(request: Request, user: User | None = Depends(current_user), db: Session = Depends(get_db)):
    require_admin(user)
    users = db.query(User).order_by(User.id.asc()).all()
    return templates.TemplateResponse("admin_users.html", ctx(request, user, users=users))


@app.post("/admin/users/{user_id}/toggle_active")
def toggle_user_active(user_id: int, user: User | None = Depends(current_user), db: Session = Depends(get_db)):
    require_admin(user)
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="用户不存在")
    if target.username == "admin" and target.is_admin:
        raise HTTPException(status_code=400, detail="不能禁用默认管理员")
    target.is_active = not target.is_active
    db.commit()
    return RedirectResponse(url="/admin/users", status_code=303)


@app.post("/admin/users/{user_id}/reset_password")
def reset_user_password(
    request: Request,
    user_id: int,
    new_password: str = Form(...),
    user: User | None = Depends(current_user),
    db: Session = Depends(get_db),
):
    require_admin(user)
    if len(new_password) < 6:
        raise HTTPException(status_code=400, detail="密码至少 6 位")
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="用户不存在")
    target.password_hash = hash_password(new_password)
    db.commit()
    return RedirectResponse(url="/admin/users", status_code=303)


@app.get("/admin/audit", response_class=HTMLResponse)
def admin_audit(request: Request, user: User | None = Depends(current_user), db: Session = Depends(get_db)):
    """管理员查看审计日志：谁在何时对哪个文件执行了何种操作及源 IP。"""
    require_admin(user)
    logs = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(500).all()
    return templates.TemplateResponse("admin_audit.html", ctx(request, user, logs=logs))


def safe_filename(name: str) -> str:
    name = name.replace("\\", "_").replace("/", "_")
    return name.strip() or "file"


def _media_type_for_response(content_type: str, for_preview: bool = False) -> str:
    """预览时对 text/plain 返回带 charset 的 Content-Type，便于浏览器正确显示。"""
    if not content_type or content_type.strip() == "":
        return "application/octet-stream"
    ct = content_type.strip().split(";")[0].strip().lower()
    if for_preview and ct == "text/plain":
        return "text/plain; charset=utf-8"
    return content_type


def _is_previewable_type(content_type: str) -> bool:
    """是否支持前端直接预览：图片、PDF、TXT。"""
    if not content_type:
        return False
    ct = content_type.strip().split(";")[0].strip().lower()
    return ct.startswith("image/") or ct == "application/pdf" or ct == "text/plain"


@app.get("/files", response_class=HTMLResponse)
def files_page(request: Request, user: User | None = Depends(current_user), db: Session = Depends(get_db)):
    u = require_user(user)
    files = db.query(FileObject).filter(FileObject.owner_id == u.id).order_by(FileObject.created_at.desc()).all()
    return templates.TemplateResponse("files.html", ctx(request, u, files=files))


@app.post("/files/upload")
async def upload_file(
    request: Request,
    f: UploadFile = File(...),
    note: str = Form(""),
    user: User | None = Depends(current_user),
    db: Session = Depends(get_db),
):
    u = require_user(user)

    original = safe_filename(f.filename or "file")
    storage_name = f"{int(datetime.utcnow().timestamp())}_{os.urandom(6).hex()}_{original}"
    stored = storage.allocate_path(u.id, storage_name)

    # 分块读取并用 hashlib.update() 分块计算 SHA256，避免大文件一次性读入内存
    HASH_BLOCK = 256 * 1024  # 256KB
    hasher = hashlib.sha256()
    data = b""
    tmp_fd = None
    try:
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp_fd = tmp.name
            while True:
                chunk = await f.read(HASH_BLOCK)
                if not chunk:
                    break
                hasher.update(chunk)
                tmp.write(chunk)
            tmp.flush()
            tmp.seek(0)
            data = tmp.read()
    finally:
        if tmp_fd and os.path.exists(tmp_fd):
            try:
                os.unlink(tmp_fd)
            except OSError:
                pass
    if not data:
        return templates.TemplateResponse(
            "files.html",
            ctx(request, u, files=db.query(FileObject).filter(FileObject.owner_id == u.id).all(), error="文件内容为空"),
            status_code=400,
        )
    size = len(data)
    ciphertext = encrypt_bytes(data)
    storage.write_content(u.id, stored.key, ciphertext)

    obj = FileObject(
        owner_id=u.id,
        original_name=original,
        storage_name=stored.key,
        content_type=f.content_type or "application/octet-stream",
        size_bytes=size,
        sha256=hasher.hexdigest(),
        note=note or "",
    )
    db.add(obj)
    db.commit()
    db.refresh(obj)
    log_audit(db, request, "upload", user=u, file_id=obj.id, file_name=obj.original_name)
    return RedirectResponse(url="/files", status_code=303)


# ---------- 断点续传：分片上传、查询已传分片、合并加密入库 ----------
RESUMABLE_CHUNK_SIZE_DEFAULT = 2 * 1024 * 1024  # 2MB
RESUMABLE_CHUNK_SIZE_MIN = 256 * 1024  # 256KB
RESUMABLE_CHUNK_SIZE_MAX = 10 * 1024 * 1024  # 10MB


def _upload_tmp_dir(upload_id: str) -> Path:
    root = Path(settings.upload_tmp_root)
    root.mkdir(parents=True, exist_ok=True)
    return root / upload_id


def _get_uploaded_chunk_indices(upload_id: str) -> list[int]:
    d = _upload_tmp_dir(upload_id)
    if not d.exists():
        return []
    indices = []
    for f in d.iterdir():
        if f.name.startswith("chunk_") and f.is_file():
            try:
                indices.append(int(f.name[6:]))
            except ValueError:
                pass
    return sorted(indices)


def _cleanup_upload_tmp(upload_id: str) -> None:
    import shutil
    d = _upload_tmp_dir(upload_id)
    if d.exists():
        shutil.rmtree(d, ignore_errors=True)


@app.post("/files/upload/init")
def resumable_upload_init(
    request: Request,
    filename: str = Form(...),
    total_size: int = Form(...),
    chunk_size: int = Form(0),
    content_type: str = Form("application/octet-stream"),
    user: User | None = Depends(current_user),
    db: Session = Depends(get_db),
):
    """初始化断点续传：创建上传会话，返回 upload_id 与分片大小。"""
    u = require_user(user)
    original = safe_filename(filename or "file")
    if total_size <= 0:
        return JSONResponse({"error": "total_size 必须大于 0"}, status_code=400)
    if chunk_size <= 0:
        chunk_size = RESUMABLE_CHUNK_SIZE_DEFAULT
    chunk_size = max(RESUMABLE_CHUNK_SIZE_MIN, min(RESUMABLE_CHUNK_SIZE_MAX, chunk_size))
    total_chunks = (total_size + chunk_size - 1) // chunk_size
    upload_id = uuid.uuid4().hex
    session = UploadSession(
        upload_id=upload_id,
        user_id=u.id,
        original_name=original,
        chunk_size=chunk_size,
        total_chunks=total_chunks,
        content_type=content_type or "application/octet-stream",
        status="uploading",
    )
    db.add(session)
    db.commit()
    return JSONResponse({
        "upload_id": upload_id,
        "chunk_size": chunk_size,
        "total_chunks": total_chunks,
    })


@app.get("/files/upload/status")
def resumable_upload_status(
    upload_id: str,
    user: User | None = Depends(current_user),
    db: Session = Depends(get_db),
):
    """查询已上传的分片索引列表，用于断点续传时只传未完成的分片。"""
    u = require_user(user)
    session = db.query(UploadSession).filter(
        UploadSession.upload_id == upload_id,
        UploadSession.user_id == u.id,
        UploadSession.status == "uploading",
    ).first()
    if not session:
        return JSONResponse({"error": "上传会话不存在或已结束"}, status_code=404)
    indices = _get_uploaded_chunk_indices(upload_id)
    return JSONResponse({"uploaded_chunks": indices, "total_chunks": session.total_chunks})


@app.post("/files/upload/chunk")
async def resumable_upload_chunk(
    request: Request,
    upload_id: str,
    chunk_index: int,
    user: User | None = Depends(current_user),
    db: Session = Depends(get_db),
):
    """上传一个分片，body 为分片原始字节。"""
    u = require_user(user)
    session = db.query(UploadSession).filter(
        UploadSession.upload_id == upload_id,
        UploadSession.user_id == u.id,
        UploadSession.status == "uploading",
    ).first()
    if not session:
        raise HTTPException(status_code=404, detail="上传会话不存在或已结束")
    if chunk_index < 0 or chunk_index >= session.total_chunks:
        raise HTTPException(status_code=400, detail="chunk_index 超出范围")
    data = await request.body()
    tmp_dir = _upload_tmp_dir(upload_id)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    chunk_path = tmp_dir / f"chunk_{chunk_index}"
    chunk_path.write_bytes(data)
    return JSONResponse({"ok": True, "chunk_index": chunk_index})


@app.post("/files/upload/complete")
def resumable_upload_complete(
    request: Request,
    upload_id: str,
    note: str = Form(""),
    user: User | None = Depends(current_user),
    db: Session = Depends(get_db),
):
    """合并全部分片、加密写入存储、创建文件记录并清理临时文件。"""
    u = require_user(user)
    session = db.query(UploadSession).filter(
        UploadSession.upload_id == upload_id,
        UploadSession.user_id == u.id,
        UploadSession.status == "uploading",
    ).first()
    if not session:
        raise HTTPException(status_code=404, detail="上传会话不存在或已结束")
    indices = _get_uploaded_chunk_indices(upload_id)
    if set(indices) != set(range(session.total_chunks)):
        return JSONResponse(
            {"error": "分片不完整", "uploaded_chunks": indices, "total_chunks": session.total_chunks},
            status_code=400,
        )
    tmp_dir = _upload_tmp_dir(upload_id)
    HASH_BLOCK = 256 * 1024  # 256KB，分块计算 SHA256 避免大文件一次性读入内存
    hasher = hashlib.sha256()
    tmp_fd = None
    try:
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp_fd = tmp.name
            for i in range(session.total_chunks):
                chunk_path = tmp_dir / f"chunk_{i}"
                with open(chunk_path, "rb") as cf:
                    while True:
                        block = cf.read(HASH_BLOCK)
                        if not block:
                            break
                        hasher.update(block)
                        tmp.write(block)
            tmp.flush()
            tmp.seek(0)
            plaintext = tmp.read()
    finally:
        if tmp_fd and os.path.exists(tmp_fd):
            try:
                os.unlink(tmp_fd)
            except OSError:
                pass
    size = len(plaintext)
    ciphertext = encrypt_bytes(plaintext)
    storage_name = f"{int(datetime.utcnow().timestamp())}_{os.urandom(6).hex()}_{session.original_name}"
    stored = storage.allocate_path(u.id, storage_name)
    storage.write_content(u.id, stored.key, ciphertext)
    obj = FileObject(
        owner_id=u.id,
        original_name=session.original_name,
        storage_name=stored.key,
        content_type=session.content_type,
        size_bytes=size,
        sha256=hasher.hexdigest(),
        note=note or "",
    )
    db.add(obj)
    db.commit()
    db.refresh(obj)
    session.status = "completed"
    db.commit()
    _cleanup_upload_tmp(upload_id)
    log_audit(db, request, "upload", user=u, file_id=obj.id, file_name=obj.original_name)
    return JSONResponse({"ok": True, "redirect": "/files"})


def _read_decrypted_file(owner_id: int, storage_name: str) -> bytes:
    """从存储读取并解密文件内容，兼容未加密旧数据。"""
    data = storage.read_content(owner_id, storage_name)
    try:
        return decrypt_bytes(data)
    except Exception:
        return data


@app.get("/files/{file_id}/download")
def download_file(
    request: Request,
    file_id: int,
    user: User | None = Depends(current_user),
    db: Session = Depends(get_db),
):
    u = require_user(user)
    obj = db.query(FileObject).filter(FileObject.id == file_id, FileObject.owner_id == u.id).first()
    if not obj:
        raise HTTPException(status_code=404, detail="文件不存在")
    try:
        plaintext = _read_decrypted_file(u.id, obj.storage_name)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="存储文件丢失")
    log_audit(db, request, "download", user=u, file_id=obj.id, file_name=obj.original_name)
    return Response(
        content=plaintext,
        media_type=_media_type_for_response(obj.content_type, for_preview=False),
        headers={"Content-Disposition": f'attachment; filename="{obj.original_name}"'},
    )


@app.get("/files/{file_id}/preview")
def preview_file(file_id: int, user: User | None = Depends(current_user), db: Session = Depends(get_db)):
    """图片、PDF、TXT 等可预览类型：解密后以正确 Content-Type 返回，便于浏览器内直接预览。"""
    u = require_user(user)
    obj = db.query(FileObject).filter(FileObject.id == file_id, FileObject.owner_id == u.id).first()
    if not obj:
        raise HTTPException(status_code=404, detail="文件不存在")
    try:
        plaintext = _read_decrypted_file(u.id, obj.storage_name)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="存储文件丢失")
    return Response(
        content=plaintext,
        media_type=_media_type_for_response(obj.content_type, for_preview=True),
        headers={"Content-Disposition": f'inline; filename="{obj.original_name}"'},
    )


@app.post("/files/{file_id}/delete")
def delete_file(
    request: Request,
    file_id: int,
    user: User | None = Depends(current_user),
    db: Session = Depends(get_db),
):
    u = require_user(user)
    obj = db.query(FileObject).filter(FileObject.id == file_id, FileObject.owner_id == u.id).first()
    if not obj:
        raise HTTPException(status_code=404, detail="文件不存在")
    log_audit(db, request, "delete", user=u, file_id=obj.id, file_name=obj.original_name)
    try:
        storage.delete(u.id, obj.storage_name)
    finally:
        db.delete(obj)
        db.commit()
    return RedirectResponse(url="/files", status_code=303)


# ---------- 分享：带签名的分享链接、有效期、提取码 ----------


@app.get("/files/{file_id}/share", response_class=HTMLResponse)
def share_form_page(
    file_id: int,
    request: Request,
    user: User | None = Depends(current_user),
    db: Session = Depends(get_db),
):
    u = require_user(user)
    obj = db.query(FileObject).filter(FileObject.id == file_id, FileObject.owner_id == u.id).first()
    if not obj:
        raise HTTPException(status_code=404, detail="文件不存在")
    return templates.TemplateResponse("share_form.html", ctx(request, u, file=obj))


@app.post("/files/{file_id}/share")
def create_share(
    request: Request,
    file_id: int,
    expiry_hours: float = Form(1.0),
    extraction_code: str = Form(""),
    max_downloads: int = Form(0),
    user: User | None = Depends(current_user),
    db: Session = Depends(get_db),
):
    u = require_user(user)
    obj = db.query(FileObject).filter(FileObject.id == file_id, FileObject.owner_id == u.id).first()
    if not obj:
        raise HTTPException(status_code=404, detail="文件不存在")
    if expiry_hours <= 0 or expiry_hours > 24 * 365:
        raise HTTPException(status_code=400, detail="有效期需在 0～8760 小时之间")
    if max_downloads < 0:
        max_downloads = 0
    expires_at = datetime.utcnow() + timedelta(hours=expiry_hours)
    extraction_code_hash = hash_password(extraction_code) if extraction_code.strip() else None
    record = ShareRecord(
        file_id=obj.id,
        owner_id=u.id,
        expires_at=expires_at,
        extraction_code_hash=extraction_code_hash,
        max_downloads=max_downloads,
        is_active=True,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    token = make_share_token(record.id, record.expires_at)
    base = str(request.base_url).rstrip("/")
    share_url = f"{base}/share/{token}"
    return templates.TemplateResponse(
        "share_created.html",
        ctx(
            request,
            u,
            share_url=share_url,
            expires_at=record.expires_at,
            requires_code=record.extraction_code_hash is not None,
        ),
    )


def _get_share_record_by_token(token: str, db: Session) -> ShareRecord | None:
    share_id = read_share_token(token)
    if not share_id:
        return None
    record = db.query(ShareRecord).filter(ShareRecord.id == share_id).first()
    if not record or not record.is_active or record.is_expired() or record.is_download_limit_reached():
        return None
    return record


@app.get("/share/{token}", response_class=HTMLResponse)
def share_page(
    request: Request,
    token: str,
    db: Session = Depends(get_db),
):
    record = _get_share_record_by_token(token, db)
    if not record:
        return templates.TemplateResponse(
            "share_show.html",
            {"request": request, "user": None, "now": datetime.now(), "error": "链接无效、已过期或已达下载次数上限。"},
            status_code=404,
        )
    base = str(request.base_url).rstrip("/")
    download_url = f"{base}/share/{token}/download"
    preview_url = f"{base}/share/{token}/preview"
    ct = (record.file.content_type or "").split(";")[0].strip().lower()
    is_previewable = ct.startswith("image/") or ct == "application/pdf" or ct == "text/plain"
    return templates.TemplateResponse(
        "share_show.html",
        {
            "request": request,
            "user": None,
            "now": datetime.now(),
            "error": None,
            "requires_code": record.extraction_code_hash is not None,
            "download_url": download_url,
            "preview_url": preview_url,
            "is_previewable": is_previewable,
            "file_name": record.file.original_name,
            "expires_at": record.expires_at,
        },
    )


@app.get("/share/{token}/download")
def share_download(
    request: Request,
    token: str,
    extraction_code: str = "",
    db: Session = Depends(get_db),
):
    record = _get_share_record_by_token(token, db)
    if not record:
        raise HTTPException(status_code=404, detail="链接无效、已过期或已达下载次数上限")
    if record.extraction_code_hash:
        if not extraction_code or not verify_password(extraction_code, record.extraction_code_hash):
            raise HTTPException(status_code=403, detail="提取码错误或未提供")
    log_audit(
        db,
        request,
        "share_download",
        user=None,
        file_id=record.file_id,
        file_name=record.file.original_name,
    )
    try:
        data = storage.read_content(record.owner_id, record.file.storage_name)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="存储文件丢失")
    try:
        plaintext = decrypt_bytes(data)
    except Exception:
        plaintext = data
    record.download_count += 1
    db.commit()
    return Response(
        content=plaintext,
        media_type=_media_type_for_response(record.file.content_type, for_preview=False),
        headers={"Content-Disposition": f'attachment; filename="{record.file.original_name}"'},
    )


@app.get("/share/{token}/preview")
def share_preview(
    request: Request,
    token: str,
    extraction_code: str = "",
    db: Session = Depends(get_db),
):
    """分享链接下的预览：校验 token/提取码后返回 inline，不增加下载次数。"""
    record = _get_share_record_by_token(token, db)
    if not record:
        raise HTTPException(status_code=404, detail="链接无效、已过期或已达下载次数上限")
    if record.extraction_code_hash:
        if not extraction_code or not verify_password(extraction_code, record.extraction_code_hash):
            raise HTTPException(status_code=403, detail="提取码错误或未提供")
    try:
        plaintext = _read_decrypted_file(record.owner_id, record.file.storage_name)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="存储文件丢失")
    return Response(
        content=plaintext,
        media_type=_media_type_for_response(record.file.content_type, for_preview=True),
        headers={"Content-Disposition": f'inline; filename="{record.file.original_name}"'},
    )

