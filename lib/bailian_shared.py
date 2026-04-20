"""百炼（Bailian）共享工具：API 端点、重试策略、工具函数"""

import base64
import mimetypes
from pathlib import Path

import aiohttp

from lib.retry import BASE_RETRYABLE_ERRORS, _should_retry

# API 端点常量
DASHSCOPE_BASE_URL = "https://dashscope.aliyuncs.com/api/v1"
IMAGE_CREATE_URL = f"{DASHSCOPE_BASE_URL}/services/aigc/image-generation/generation"
VIDEO_CREATE_URL = f"{DASHSCOPE_BASE_URL}/services/aigc/video-generation/video-synthesis"
TASK_QUERY_URL = f"{DASHSCOPE_BASE_URL}/tasks/{{task_id}}"
UPLOAD_POLICY_URL = f"{DASHSCOPE_BASE_URL}/uploads"

# 默认轮询参数
DEFAULT_IMAGE_POLL_INTERVAL = 5  # 图片轮询间隔（秒）
DEFAULT_VIDEO_POLL_INTERVAL = 15  # 视频轮询间隔（秒）
DEFAULT_MAX_POLL_ATTEMPTS = 60  # 图片最大轮询次数
DEFAULT_VIDEO_MAX_POLL_ATTEMPTS = 40  # 视频最大轮询次数

# OSS 缓存过期时间（47小时，比 48小时有效期提前1小时）
OSS_URL_TTL_SECONDS = 47 * 3600


def bailian_should_retry(exc: Exception) -> bool:
    """
    HTTP 400（参数错误）不重试，其他状态码遵循默认重试规则。
    """
    if isinstance(exc, aiohttp.ClientResponseError):
        if exc.status == 400:
            return False
    return _should_retry(exc, BASE_RETRYABLE_ERRORS)


def encode_image_to_data_uri(file_path: str | Path) -> str:
    """将本地图片转为 base64 data URI（用于图片生成的参考图）"""
    file_path = Path(file_path)
    mime_type, _ = mimetypes.guess_type(str(file_path))
    if not mime_type or not mime_type.startswith("image/"):
        mime_type = "image/jpeg"

    image_data = file_path.read_bytes()
    b64 = base64.b64encode(image_data).decode("utf-8")
    return f"data:{mime_type};base64,{b64}"


def build_headers(api_key: str, *, async_mode: bool = True, oss_resolve: bool = False) -> dict[str, str]:
    """构建百炼 API 请求头"""
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    if async_mode:
        headers["X-DashScope-Async"] = "enable"
    if oss_resolve:
        headers["X-DashScope-OssResourceResolve"] = "enable"
    return headers
