"""
认证核心模块

提供密码生成、JWT token 创建/验证、凭据校验等功能。
同时支持 API Key 认证（`arc-` 前缀的 Bearer token）。
"""

import hashlib
import logging
import os
import secrets
import string
import time
from collections import OrderedDict
from datetime import UTC
from pathlib import Path
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Query, Header
from fastapi.security import OAuth2PasswordBearer
from pwdlib import PasswordHash
from pydantic import BaseModel, ConfigDict

from lib import PROJECT_ROOT

logger = logging.getLogger(__name__)


class CurrentUserInfo(BaseModel):
    """Current authenticated user info."""

    id: str
    sub: str
    role: str = "admin"

    model_config = ConfigDict(frozen=True)


# JWT 签名密钥缓存
_cached_token_secret: str | None = None

# Token 有效期：7 天
TOKEN_EXPIRY_SECONDS = 7 * 24 * 3600

# OAuth2 scheme
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token")
oauth2_scheme_optional = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token", auto_error=False)

# 密码哈希
_password_hash = PasswordHash.recommended()
_cached_password_hash: str | None = None

# OA 认证配置
OA_AUTH_ENABLED = os.environ.get("OA_AUTH_ENABLED", "false").lower() == "true"
OA_SIGN_SALT = os.environ.get("OA_SIGN_SALT", "")
OA_TIMESTAMP_TOLERANCE = int(os.environ.get("OA_TIMESTAMP_TOLERANCE", "180"))

# OA 请求ID去重缓存（防重放攻击）
# 使用 OrderedDict 实现简单的 LRU 缓存
_oa_nonce_cache: OrderedDict[str, float] = OrderedDict()
_OA_NONCE_CACHE_MAX = 10000
_OA_NONCE_CACHE_TTL = 600  # 10 分钟


def generate_password(length: int = 16) -> str:
    """生成随机字母数字密码"""
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def get_token_secret() -> str:
    """获取 JWT 签名密钥

    优先使用 AUTH_TOKEN_SECRET 环境变量，否则自动生成并缓存。
    """
    global _cached_token_secret

    env_secret = os.environ.get("AUTH_TOKEN_SECRET")
    if env_secret:
        return env_secret

    if _cached_token_secret is not None:
        return _cached_token_secret

    _cached_token_secret = secrets.token_hex(32)
    logger.info("已自动生成 JWT 签名密钥")
    return _cached_token_secret


def create_token(username: str) -> str:
    """创建 JWT token

    Args:
        username: 用户名

    Returns:
        JWT token 字符串
    """
    now = time.time()
    payload = {
        "sub": username,
        "iat": now,
        "exp": now + TOKEN_EXPIRY_SECONDS,
    }
    return jwt.encode(payload, get_token_secret(), algorithm="HS256")


def verify_token(token: str) -> dict | None:
    """验证 JWT token

    Args:
        token: JWT token 字符串

    Returns:
        成功返回 payload dict，失败返回 None
    """
    try:
        payload = jwt.decode(token, get_token_secret(), algorithms=["HS256"])
        return payload
    except (jwt.InvalidTokenError, jwt.ExpiredSignatureError):
        return None


DOWNLOAD_TOKEN_EXPIRY_SECONDS = 300  # 5 分钟


def create_download_token(username: str, project_name: str) -> str:
    """签发短时效下载 token，用于浏览器原生下载认证"""
    now = time.time()
    payload = {
        "sub": username,
        "project": project_name,
        "purpose": "download",
        "iat": now,
        "exp": now + DOWNLOAD_TOKEN_EXPIRY_SECONDS,
    }
    return jwt.encode(payload, get_token_secret(), algorithm="HS256")


def verify_download_token(token: str, project_name: str) -> dict:
    """验证下载 token

    Returns:
        成功返回 payload dict

    Raises:
        jwt.ExpiredSignatureError: token 已过期
        jwt.InvalidTokenError: token 无效
        ValueError: purpose 或 project 不匹配
    """
    payload = jwt.decode(token, get_token_secret(), algorithms=["HS256"])
    if payload.get("purpose") != "download":
        raise ValueError("token purpose 不匹配")
    if payload.get("project") != project_name:
        raise ValueError("token project 不匹配")
    return payload


def _get_password_hash() -> str:
    """获取当前密码的哈希值（缓存）"""
    global _cached_password_hash
    if _cached_password_hash is None:
        raw = os.environ.get("AUTH_PASSWORD", "")
        _cached_password_hash = _password_hash.hash(raw)
    return _cached_password_hash


def check_credentials(username: str, password: str) -> bool:
    """校验用户名密码（使用哈希比对）

    从 AUTH_USERNAME（默认 admin）和 AUTH_PASSWORD 环境变量读取。
    即使用户名不匹配也执行哈希验证，防止时序攻击。
    """
    expected_username = os.environ.get("AUTH_USERNAME", "admin")
    pw_hash = _get_password_hash()
    username_ok = secrets.compare_digest(username, expected_username)
    password_ok = _password_hash.verify(password, pw_hash)
    return username_ok and password_ok


def ensure_auth_password(env_path: str | None = None) -> str:
    """确保 AUTH_PASSWORD 已设置

    如果 AUTH_PASSWORD 环境变量为空，自动生成密码，写入环境变量，
    回写到 .env 文件，并用 logger.warning 输出到控制台。

    Args:
        env_path: .env 文件路径，默认为项目根目录的 .env

    Returns:
        当前的 AUTH_PASSWORD 值
    """
    password = os.environ.get("AUTH_PASSWORD")
    if password:
        return password

    # 自动生成密码
    password = generate_password()
    os.environ["AUTH_PASSWORD"] = password

    # 回写到 .env 文件
    if env_path is None:
        env_path = str(PROJECT_ROOT / ".env")

    env_file = Path(env_path)
    try:
        if env_file.exists():
            lines = env_file.read_text().splitlines()
            new_lines = []
            found = False
            for line in lines:
                if not found and line.strip().startswith("AUTH_PASSWORD="):
                    new_lines.append(f"AUTH_PASSWORD={password}")
                    found = True
                else:
                    new_lines.append(line)
            if not found:
                new_lines.append(f"AUTH_PASSWORD={password}")
            new_content = "\n".join(new_lines) + "\n"
            # 使用原地写入（truncate + write）保留 inode，兼容 Docker bind mount
            with open(env_file, "r+") as f:
                f.seek(0)
                f.write(new_content)
                f.truncate()
        else:
            env_file.write_text(f"AUTH_PASSWORD={password}\n")
    except OSError:
        logger.warning("无法写入 .env 文件: %s", env_path)

    logger.warning("已自动生成认证密码，请查看 .env 文件中的 AUTH_PASSWORD 字段")
    return password


# ---------------------------------------------------------------------------
# API Key 认证支持
# ---------------------------------------------------------------------------

API_KEY_PREFIX = "arc-"
API_KEY_CACHE_TTL = 300  # 5 分钟

# LRU 缓存：key_hash → (payload_dict | None, expires_at_timestamp)
# payload 为 None 表示 key 不存在或已过期（负缓存）
# 使用 OrderedDict 实现 LRU：命中时 move_to_end，淘汰时 popitem(last=False)
_api_key_cache: OrderedDict[str, tuple[dict | None, float]] = OrderedDict()
_API_KEY_CACHE_MAX = 512


def _hash_api_key(key: str) -> str:
    """计算 API Key 的 SHA-256 哈希。"""
    return hashlib.sha256(key.encode()).hexdigest()


def invalidate_api_key_cache(key_hash: str) -> None:
    """立即清除指定 key_hash 的缓存条目（key 删除时调用）。"""
    _api_key_cache.pop(key_hash, None)


def _get_cached_api_key_payload(key_hash: str) -> tuple[bool, dict | None]:
    """从缓存中查找。返回 (命中, payload 或 None)。命中时将条目移至末尾（LRU）。"""
    entry = _api_key_cache.get(key_hash)
    if entry is None:
        return False, None
    payload, expiry = entry
    if time.monotonic() > expiry:
        _api_key_cache.pop(key_hash, None)
        return False, None
    _api_key_cache.move_to_end(key_hash)
    return True, payload


def _set_api_key_cache(key_hash: str, payload: dict | None, expires_at_ts: float | None = None) -> None:
    """写入缓存（含 LRU 淘汰）。

    正向缓存（payload 非 None）TTL 以 key 实际过期时间为上界，
    避免 key 过期后仍在缓存中通过验证的安全问题。
    """
    if len(_api_key_cache) >= _API_KEY_CACHE_MAX:
        # 淘汰最久未使用的条目（LRU：OrderedDict 头部）
        _api_key_cache.popitem(last=False)
    ttl = API_KEY_CACHE_TTL
    if payload is not None and expires_at_ts is not None:
        time_to_expiry = expires_at_ts - time.monotonic()
        if time_to_expiry <= 0:
            # key 已过期，写入负缓存
            _api_key_cache[key_hash] = (None, time.monotonic() + API_KEY_CACHE_TTL)
            return
        ttl = min(ttl, time_to_expiry)
    _api_key_cache[key_hash] = (payload, time.monotonic() + ttl)


async def _verify_api_key(token: str) -> dict | None:
    """验证 API Key token，返回 payload dict 或 None（失败/过期/不存在）。

    内部先查缓存，缓存未命中再查数据库。
    查库成功后更新 last_used_at（后台异步，不阻塞响应）。
    """
    key_hash = _hash_api_key(token)

    # 缓存查询
    hit, cached_payload = _get_cached_api_key_payload(key_hash)
    if hit:
        return cached_payload

    # 数据库查询
    from lib.db import async_session_factory
    from lib.db.repositories.api_key_repository import ApiKeyRepository

    async with async_session_factory() as session:
        async with session.begin():
            repo = ApiKeyRepository(session)
            row = await repo.get_by_hash(key_hash)

    if row is None:
        _set_api_key_cache(key_hash, None)
        return None

    # 检查过期
    expires_at = row.get("expires_at")
    expires_at_monotonic: float | None = None
    if expires_at:
        from datetime import datetime

        try:
            exp_dt = expires_at
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=UTC)
            if datetime.now(UTC) >= exp_dt:
                _set_api_key_cache(key_hash, None)
                return None
            # 将过期时刻转换为 monotonic 时间戳，供缓存 TTL 上界计算
            remaining_secs = (exp_dt - datetime.now(UTC)).total_seconds()
            expires_at_monotonic = time.monotonic() + remaining_secs
        except (ValueError, TypeError):
            logger.warning("API Key expires_at 值格式无法解析，忽略过期检查: %r", expires_at)

    payload = {"sub": f"apikey:{row['name']}", "via": "apikey"}
    _set_api_key_cache(key_hash, payload, expires_at_ts=expires_at_monotonic)

    # 异步更新 last_used_at（不阻塞，保存引用防止 GC）
    import asyncio

    async def _touch():
        try:
            async with async_session_factory() as s:
                async with s.begin():
                    await ApiKeyRepository(s).touch_last_used(key_hash)
        except Exception:
            logger.exception("更新 API Key last_used_at 失败（非致命）")

    _touch_task = asyncio.create_task(_touch())
    _touch_task.add_done_callback(lambda _: None)  # suppress "never retrieved" warning

    return payload


def _verify_and_get_payload(token: str) -> dict:
    """同步验证 JWT token 并在失败时抛出 401 异常。（仅用于 JWT 路径）"""
    payload = verify_token(token)
    if payload is None:
        raise HTTPException(
            status_code=401,
            detail="token 无效或已过期",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return payload


async def _verify_and_get_payload_async(token: str) -> dict:
    """异步验证 token，支持 API Key（arc- 前缀）和 JWT 两种模式。"""
    if token.startswith(API_KEY_PREFIX):
        payload = await _verify_api_key(token)
        if payload is None:
            raise HTTPException(
                status_code=401,
                detail="API Key 无效、已过期或不存在",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return payload
    # JWT 路径
    return _verify_and_get_payload(token)


def _payload_to_user(payload: dict) -> CurrentUserInfo:
    """Convert a verified JWT/API-key/OA payload to CurrentUserInfo."""
    from lib.db.base import DEFAULT_USER_ID

    sub = payload.get("sub", "")
    # OA 用户使用真实 user_id，其他认证方式使用默认 user_id
    user_id = payload.get("user_id", DEFAULT_USER_ID)
    return CurrentUserInfo(id=user_id, sub=sub, role="admin")


# ---------------------------------------------------------------------------
# OA 认证支持
# ---------------------------------------------------------------------------


def _verify_oa_signature(
    gw_uid: str,
    gw_timestamp: str,
    gw_ext_data: str,
    gw_seq: str,
    gw_sign: str,
) -> None:
    """验证 OA 签名

    签名算法: SHA256("$uid,$timestamp,$ext_data,$seq,$salt")

    Raises:
        HTTPException: 签名验证失败时抛出 401
    """
    logger.debug(f"[OA] Starting signature verification for uid={gw_uid}, seq={gw_seq}")

    # 1. 时间戳验证（防重放攻击）
    try:
        timestamp = int(gw_timestamp)
    except ValueError:
        logger.error(f"[OA] Invalid timestamp format: {gw_timestamp}")
        raise HTTPException(status_code=401, detail="Invalid timestamp format")

    now = time.time()
    time_diff = abs(now - timestamp)
    if time_diff > OA_TIMESTAMP_TOLERANCE:
        logger.error(
            f"[OA] Timestamp out of range: diff={time_diff}s, tolerance={OA_TIMESTAMP_TOLERANCE}s, "
            f"now={now}, timestamp={timestamp}"
        )
        raise HTTPException(
            status_code=401,
            detail=f"Timestamp out of range (tolerance: {OA_TIMESTAMP_TOLERANCE}s)",
        )
    logger.debug(f"[OA] Timestamp valid: diff={time_diff}s")

    # 2. 请求ID去重检查（防重放攻击）
    if gw_seq in _oa_nonce_cache:
        logger.error(f"[OA] Duplicate request ID: {gw_seq}")
        raise HTTPException(status_code=401, detail="Duplicate request ID")
    logger.debug(f"[OA] Request ID unique: {gw_seq}")

    # 3. 签名计算
    sign_string = f"{gw_uid},{gw_timestamp},{gw_ext_data},{gw_seq},{OA_SIGN_SALT}"
    expected_sign = hashlib.sha256(sign_string.encode()).hexdigest()
    logger.debug(
        f"[OA] Sign string: uid={gw_uid}, timestamp={gw_timestamp}, ext_data={gw_ext_data}, seq={gw_seq}"
    )
    logger.debug(f"[OA] Expected sign: {expected_sign}")
    logger.debug(f"[OA] Received sign: {gw_sign}")

    # 4. 常量时间比较（防时序攻击）
    if not secrets.compare_digest(gw_sign.lower(), expected_sign.lower()):
        logger.error(
            f"[OA] Signature mismatch: expected={expected_sign}, received={gw_sign}"
        )
        raise HTTPException(status_code=401, detail="Invalid signature")
    logger.debug("[OA] Signature valid")

    # 5. 记录请求ID（缓存淘汰策略：LRU）
    if len(_oa_nonce_cache) >= _OA_NONCE_CACHE_MAX:
        _oa_nonce_cache.popitem(last=False)
    _oa_nonce_cache[gw_seq] = time.monotonic() + _OA_NONCE_CACHE_TTL
    logger.debug(f"[OA] Request ID cached: {gw_seq}")


async def _verify_oa_headers(
    gw_uid: str | None = Header(None, alias="Gw-Uid"),
    gw_timestamp: str | None = Header(None, alias="Gw-Timestamp"),
    gw_seq: str | None = Header(None, alias="Gw-Seq"),
    gw_sign: str | None = Header(None, alias="Gw-Sign"),
    gw_ext_data: str | None = Header(None, alias="Gw-Ext-Data"),
) -> dict | None:
    """检测并验证 OA 请求头，返回 payload 或 None（非 OA 请求）

    Returns:
        dict: OA 认证 payload {sub: "oa:{uid}", via: "oa", uid: uid, user_id: "oa-{uid}"}
        None: 不是 OA 请求（缺少必需头或未启用 OA 认证）

    Raises:
        HTTPException: OA 请求但验证失败
    """
    # 调试日志：打印接收到的 OA 头
    logger.debug(
        f"[OA] Headers received: uid={gw_uid}, timestamp={gw_timestamp}, seq={gw_seq}, "
        f"sign={gw_sign[:20] if gw_sign else None}..., ext_data={gw_ext_data}"
    )
    logger.debug(f"[OA] OA_AUTH_ENABLED={OA_AUTH_ENABLED}, OA_SIGN_SALT={'***set***' if OA_SIGN_SALT else 'NOT_SET'}")

    # 如果未启用 OA 认证，直接返回 None
    if not OA_AUTH_ENABLED:
        logger.debug("[OA] OA authentication is disabled, skipping")
        return None

    # 检测是否为 OA 请求（必需字段全部存在才认为是 OA 请求）
    missing_headers = []
    if not gw_uid:
        missing_headers.append("Gw-Uid")
    if not gw_timestamp:
        missing_headers.append("Gw-Timestamp")
    if not gw_seq:
        missing_headers.append("Gw-Seq")
    if not gw_sign:
        missing_headers.append("Gw-Sign")

    if missing_headers:
        logger.debug(f"[OA] Not an OA request, missing headers: {', '.join(missing_headers)}")
        return None

    logger.info(f"[OA] Detected OA request from uid={gw_uid}")

    # OA 盐值检查（防止配置错误）
    if not OA_SIGN_SALT:
        logger.error("[OA] OA_SIGN_SALT not configured but OA auth is enabled")
        raise HTTPException(status_code=500, detail="OA authentication misconfigured")

    # 执行签名验证
    try:
        _verify_oa_signature(
            gw_uid=gw_uid,
            gw_timestamp=gw_timestamp,
            gw_ext_data=gw_ext_data or "",
            gw_seq=gw_seq,
            gw_sign=gw_sign,
        )
    except HTTPException as e:
        logger.error(f"[OA] Signature verification failed for uid={gw_uid}: {e.detail}")
        raise

    # 计算 OA 用户的 user_id
    user_id = f"oa-{gw_uid}"

    # 自动创建 OA 用户（如果不存在）
    from lib.db import async_session_factory
    from lib.db.repositories.user_repository import UserRepository

    async with async_session_factory() as session:
        async with session.begin():
            repo = UserRepository(session)
            user = await repo.get(user_id)
            if user is None:
                # 创建新用户
                await repo.create(
                    id=user_id,
                    username=gw_uid,
                    role="admin",
                    is_active=True,
                )
                logger.info(f"[OA] Auto-created OA user: {user_id}")
            else:
                logger.debug(f"[OA] User already exists: {user_id}")

    logger.info(f"[OA] Authentication successful for uid={gw_uid}, user_id={user_id}")

    # 返回 payload（包含 user_id）
    return {
        "sub": f"oa:{gw_uid}",
        "via": "oa",
        "uid": gw_uid,
        "user_id": user_id,
    }


async def get_current_user(
    token: Annotated[str | None, Depends(oauth2_scheme_optional)] = None,
    oa_payload: Annotated[dict | None, Depends(_verify_oa_headers)] = None,
) -> CurrentUserInfo:
    """标准认证依赖 — 支持 OA、JWT 和 API Key Bearer token。"""
    # OA 认证优先级最高
    if oa_payload is not None:
        logger.debug(f"[Auth] Using OA authentication: {oa_payload.get('sub')}")
        return _payload_to_user(oa_payload)

    # OA 不存在时，检查 Bearer token
    if not token:
        logger.debug("[Auth] No OA payload and no Bearer token, authentication failed")
        raise HTTPException(
            status_code=401,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )

    logger.debug(f"[Auth] OA payload is None, trying JWT/API Key with token: {token[:20]}...")
    payload = await _verify_and_get_payload_async(token)
    logger.debug(f"[Auth] JWT/API Key authentication successful: {payload.get('sub')}")
    return _payload_to_user(payload)


async def get_current_user_flexible(
    token: Annotated[str | None, Depends(oauth2_scheme_optional)] = None,
    query_token: str | None = Query(None, alias="token"),
    oa_payload: Annotated[dict | None, Depends(_verify_oa_headers)] = None,
) -> CurrentUserInfo:
    """SSE 认证依赖 — 同时支持 OA、Authorization header 和 ?token= query param。"""
    # OA 认证优先级最高
    if oa_payload is not None:
        return _payload_to_user(oa_payload)

    raw = token or query_token
    if not raw:
        raise HTTPException(
            status_code=401,
            detail="缺少认证 token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    payload = await _verify_and_get_payload_async(raw)
    return _payload_to_user(payload)


# Type aliases for FastAPI dependency injection
CurrentUser = Annotated[CurrentUserInfo, Depends(get_current_user)]
CurrentUserFlexible = Annotated[CurrentUserInfo, Depends(get_current_user_flexible)]
