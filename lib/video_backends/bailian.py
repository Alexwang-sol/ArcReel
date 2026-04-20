"""百炼（Bailian）视频生成后端"""

import asyncio
import hashlib
import json
import logging
import time
from pathlib import Path

import aiohttp
import requests

from lib.bailian_shared import (
    DEFAULT_VIDEO_MAX_POLL_ATTEMPTS,
    DEFAULT_VIDEO_POLL_INTERVAL,
    OSS_URL_TTL_SECONDS,
    TASK_QUERY_URL,
    UPLOAD_POLICY_URL,
    VIDEO_CREATE_URL,
    bailian_should_retry,
    build_headers,
)
from lib.providers import PROVIDER_BAILIAN
from lib.retry import with_retry_async
from lib.video_backends.base import (
    VideoCapabilities,
    VideoCapability,
    VideoGenerationRequest,
    VideoGenerationResult,
    download_video,
)

logger = logging.getLogger(__name__)


class BailianVideoBackend:
    DEFAULT_MODEL = "wan2.7-i2v"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str | None = None,
        oss_upload_cache_path: str | None = None,
    ):
        if not api_key:
            raise ValueError("BAILIAN_API_KEY 未设置")

        self._api_key = api_key
        self._model = model or self.DEFAULT_MODEL

        # OSS 缓存：默认 projects/.bailian_oss_cache.json
        if oss_upload_cache_path is None:
            oss_upload_cache_path = "projects/.bailian_oss_cache.json"

        self._oss_cache_path = oss_upload_cache_path
        self._oss_cache: dict[str, dict] = {}
        self._load_oss_cache()

        self._capabilities: set[VideoCapability] = {
            VideoCapability.TEXT_TO_VIDEO,
            VideoCapability.IMAGE_TO_VIDEO,
        }

    @property
    def name(self) -> str:
        return PROVIDER_BAILIAN

    @property
    def model(self) -> str:
        return self._model

    @property
    def capabilities(self) -> set[VideoCapability]:
        return self._capabilities

    @property
    def video_capabilities(self) -> VideoCapabilities:
        return VideoCapabilities(last_frame=True)

    async def generate(self, request: VideoGenerationRequest) -> VideoGenerationResult:
        """生成视频：上传 OSS -> 创建任务 -> 轮询 -> 下载"""
        # 1. 校验时长
        if not (2 <= request.duration_seconds <= 15):
            raise ValueError(f"百炼时长必须在 2-15 秒范围内，当前: {request.duration_seconds}")

        # 2. 构建 media（上传本地图片到 OSS）
        media = await self._build_media(request)

        # 3. 创建任务
        task_id = await self._create_task(request, media)

        # 4. 轮询直到完成
        video_url = await self._poll_task(task_id)

        # 5. 下载视频
        await download_video(video_url, request.output_path)
        logger.info("百炼视频下载完成: %s", request.output_path)

        return VideoGenerationResult(
            video_path=request.output_path,
            provider=PROVIDER_BAILIAN,
            model=self._model,
            duration_seconds=request.duration_seconds,
            video_uri=video_url,
            generate_audio=True,
        )

    # OSS 缓存管理（核心逻辑）

    def _load_oss_cache(self) -> None:
        """从磁盘加载 OSS 上传缓存，清理过期条目"""
        try:
            cache_path = Path(self._oss_cache_path)
            if not cache_path.exists():
                return

            with open(cache_path, encoding="utf-8") as f:
                raw: dict = json.load(f)

            now = time.time()
            self._oss_cache = {k: v for k, v in raw.items() if now - v.get("uploaded_at", 0) < OSS_URL_TTL_SECONDS}
            logger.debug("百炼 OSS 缓存已加载: %d 条有效", len(self._oss_cache))
        except Exception as e:
            logger.warning("百炼 OSS 缓存加载失败: %s", e)

    def _save_oss_cache(self) -> None:
        """持久化 OSS 缓存到磁盘"""
        try:
            cache_path = Path(self._oss_cache_path)
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump(self._oss_cache, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.warning("百炼 OSS 缓存保存失败: %s", e)

    @staticmethod
    def _file_sha256(file_path: Path) -> str:
        """计算文件的 SHA-256 哈希"""
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def _cache_key(self, sha256: str) -> str:
        """构建缓存 key：<sha256>:<model>"""
        return f"{sha256}:{self._model}"

    def _get_cached_oss_url(self, sha256: str) -> str | None:
        """从缓存中获取 oss:// URL（如果存在且未过期）"""
        entry = self._oss_cache.get(self._cache_key(sha256))
        if entry is None:
            return None
        if time.time() - entry["uploaded_at"] >= OSS_URL_TTL_SECONDS:
            del self._oss_cache[self._cache_key(sha256)]
            return None
        return entry["oss_url"]

    def _set_cached_oss_url(self, sha256: str, oss_url: str) -> None:
        """缓存 oss:// URL"""
        self._oss_cache[self._cache_key(sha256)] = {
            "oss_url": oss_url,
            "uploaded_at": time.time(),
        }
        self._save_oss_cache()

    # OSS 上传流程

    async def _local_path_to_oss_url(self, file_path: Path) -> str:
        """将本地文件上传到 OSS，返回 oss:// URL（带缓存）"""
        sha256 = self._file_sha256(file_path)
        cached = self._get_cached_oss_url(sha256)
        if cached:
            logger.info("百炼 OSS 缓存命中: %s (%s...)", file_path.name, sha256[:8])
            return cached

        # 上传到 OSS
        async with aiohttp.ClientSession() as session:
            policy = await self._get_upload_policy(session)
            oss_url = await self._upload_to_oss(policy, file_path)

        self._set_cached_oss_url(sha256, oss_url)
        return oss_url

    async def _get_upload_policy(self, session: aiohttp.ClientSession) -> dict:
        """获取 OSS 上传凭证"""
        headers = build_headers(self._api_key, async_mode=False)
        params = {"action": "getPolicy", "model": self._model}

        async with session.get(
            UPLOAD_POLICY_URL, headers=headers, params=params, timeout=aiohttp.ClientTimeout(total=15)
        ) as response:
            if response.status != 200:
                error_text = await response.text()
                raise ValueError(f"获取 OSS 上传凭证失败: {error_text}")
            resp = await response.json()
            return resp["data"]

    async def _upload_to_oss(self, policy: dict, file_path: Path) -> str:
        """上传文件到 OSS，返回 oss:// URL"""
        file_name = file_path.name
        key = f"{policy['upload_dir']}/{file_name}"

        def _sync_upload():
            """同步 OSS 上传（使用 requests）"""
            with open(file_path, "rb") as file:
                files = {
                    "OSSAccessKeyId": (None, policy["oss_access_key_id"]),
                    "Signature": (None, policy["signature"]),
                    "policy": (None, policy["policy"]),
                    "x-oss-object-acl": (None, policy["x_oss_object_acl"]),
                    "x-oss-forbid-overwrite": (None, policy["x_oss_forbid_overwrite"]),
                    "key": (None, key),
                    "success_action_status": (None, "200"),
                    "file": (file_name, file),
                }
                response = requests.post(policy["upload_host"], files=files, timeout=60)

            if response.status_code != 200:
                raise RuntimeError(f"OSS 上传失败: {response.text}")

            return f"oss://{key}"

        # 在线程池中执行同步上传（避免阻塞事件循环）
        oss_url = await asyncio.to_thread(_sync_upload)
        logger.info("百炼图片已上传: %s -> %s", file_path.name, oss_url)
        return oss_url

    # media 构建

    async def _build_media(self, request: VideoGenerationRequest) -> list:
        """
        构建 media 列表：first_frame 和 last_frame（如果有）。
        本地文件自动上传到 OSS。
        """
        media = []

        # first_frame
        if request.start_image:
            start_path = Path(request.start_image)
            if start_path.exists():
                oss_url = await self._local_path_to_oss_url(start_path)
                media.append({"type": "first_frame", "url": oss_url})
            elif request.start_image.startswith(("http://", "https://", "oss://")):
                media.append({"type": "first_frame", "url": request.start_image})

        # last_frame
        if request.end_image:
            end_path = Path(request.end_image)
            if end_path.exists():
                oss_url = await self._local_path_to_oss_url(end_path)
                media.append({"type": "last_frame", "url": oss_url})
            elif request.end_image.startswith(("http://", "https://", "oss://")):
                media.append({"type": "last_frame", "url": request.end_image})

        if not media:
            raise ValueError("百炼视频生成至少需要 first_frame")

        return media

    # 任务创建和轮询

    @with_retry_async(retry_if=bailian_should_retry)
    async def _create_task(self, request: VideoGenerationRequest, media: list) -> str:
        """创建视频生成任务（带重试）"""
        payload = {
            "model": self._model,
            "input": {
                "prompt": request.prompt,
                "media": media,
            },
            "parameters": {
                "resolution": self._map_resolution(request.resolution, request.aspect_ratio),
                "duration": request.duration_seconds,
                "prompt_extend": True,
                "watermark": False,
            },
        }

        # 检查是否使用了 oss:// URL
        has_oss = any(item["url"].startswith("oss://") for item in media)
        headers = build_headers(self._api_key, async_mode=True, oss_resolve=has_oss)

        async with aiohttp.ClientSession() as session:
            async with session.post(
                VIDEO_CREATE_URL, json=payload, headers=headers, timeout=aiohttp.ClientTimeout(total=30)
            ) as response:
                if response.status != 200:
                    error_text = await response.text()
                    logger.error("百炼视频任务创建失败: HTTP %d - %s", response.status, error_text)
                response.raise_for_status()
                resp_json = await response.json()

                if "code" in resp_json:
                    raise RuntimeError(f"百炼视频任务创建失败: {resp_json['code']} - {resp_json.get('message')}")

                task_id = resp_json["output"]["task_id"]
                logger.info("百炼视频任务已创建: %s", task_id)
                return task_id

    async def _poll_task(self, task_id: str) -> str:
        """轮询任务状态，返回视频 URL"""
        url = TASK_QUERY_URL.format(task_id=task_id)
        headers = build_headers(self._api_key, async_mode=False)

        for attempt in range(DEFAULT_VIDEO_MAX_POLL_ATTEMPTS):
            await asyncio.sleep(DEFAULT_VIDEO_POLL_INTERVAL)

            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=15)) as response:
                        response.raise_for_status()
                        resp_json = await response.json()
            except Exception as e:
                logger.warning("百炼视频轮询异常 (attempt %d): %s", attempt + 1, e)
                continue

            output = resp_json.get("output", {})
            status = output.get("task_status")
            logger.debug("百炼任务 %s 状态: %s", task_id, status)

            if status == "SUCCEEDED":
                video_url = output.get("video_url")
                if not video_url:
                    raise RuntimeError("任务成功但未返回视频 URL")
                logger.info("百炼视频生成成功: %s", video_url)
                return video_url

            elif status in ("FAILED", "CANCELED", "UNKNOWN"):
                error_msg = output.get("message", "未知错误")
                raise RuntimeError(f"百炼视频生成失败: {status} - {error_msg}")

        raise TimeoutError(f"百炼视频生成超时（{DEFAULT_VIDEO_MAX_POLL_ATTEMPTS} 次轮询）")

    @staticmethod
    def _map_resolution(resolution: str, aspect_ratio: str) -> str:
        """
        将 ArcReel 的 resolution 映射为百炼 resolution 参数。
        简化策略：返回 "720P" 或 "1080P"。
        """
        if "1080" in resolution.lower():
            return "1080P"
        return "720P"
