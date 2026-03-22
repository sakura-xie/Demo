import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import settings


def _get_aes_key() -> bytes:
    """
    从应用的 secret_key 派生出 32 字节 AES 密钥。
    真实生产环境建议：
    - 使用独立的环境变量 APP_ENC_KEY
    - 存在专门的密钥管理服务（KMS / HSM）
    """
    return hashlib.sha256(settings.secret_key.encode("utf-8")).digest()


def encrypt_bytes(plaintext: bytes) -> bytes:
    """
    使用 AES-GCM 对文件内容做服务端加密：
    - 生成 12 字节随机 IV
    - 返回格式：IV(12字节) + CipherText(含Tag)
    """
    key = _get_aes_key()
    aesgcm = AESGCM(key)
    iv = os.urandom(12)
    ct = aesgcm.encrypt(iv, plaintext, associated_data=None)
    return iv + ct


def decrypt_bytes(data: bytes) -> bytes:
    """
    解密 encrypt_bytes 的结果，如果解密失败会抛异常。
    """
    if len(data) < 12:
        raise ValueError("ciphertext too short")
    key = _get_aes_key()
    aesgcm = AESGCM(key)
    iv, ct = data[:12], data[12:]
    return aesgcm.decrypt(iv, ct, associated_data=None)

