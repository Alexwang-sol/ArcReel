"""百炼（Bailian）图片生成后端"""

import asyncio
import logging
from pathlib import Path

import aiohttp
import httpx

from lib.bailian_shared import (
    DEFAULT_IMAGE_POLL_INTERVAL,
    DEFAULT_MAX_POLL_ATTEMPTS,
    IMAGE_CREATE_URL,
    TASK_QUERY_URL,
    bailian_should_retry,
    build_headers,
    encode_image_to_data_uri,
)
from lib.image_backends.base import (
    ImageCapability,
    ImageGenerationRequest,
    ImageGenerationResult,
)
from lib.providers import PROVIDER_BAILIAN
from lib.retry import with_retry_async

logger = logging.getLogger(__name__)


class BailianImageBackend:
    DEFAULT_MODEL = "wan2.7-image-pro"

    def __init__(self, *, api_key: str | None = None, model: str | None = None):
        if not api_key:
            raise ValueError("BAILIAN_API_KEY 未设置")

        self._api_key = api_key
        self._model = model or self.DEFAULT_MODEL
        self._capabilities: set[ImageCapability] = {
            ImageCapability.TEXT_TO_IMAGE,
            ImageCapability.IMAGE_TO_IMAGE,
        }

    @property
    def name(self) -> str:
        return PROVIDER_BAILIAN

    @property
    def model(self) -> str:
        return self._model

    @property
    def capabilities(self) -> set[ImageCapability]:
        return self._capabilities

    async def generate(self, request: ImageGenerationRequest) -> ImageGenerationResult:
        """生成图片：创建任务 -> 轮询 -> 下载"""
        task_id = await self._create_task(request)
        image_url = await self._poll_task(task_id)

        # 下载图片到本地
        await self._download_image(image_url, request.output_path)
        logger.info("百炼图片下载完成: %s", request.output_path)

        return ImageGenerationResult(
            image_path=request.output_path,
            provider=PROVIDER_BAILIAN,
            model=self._model,
            image_uri=image_url,
        )

    @with_retry_async(retry_if=bailian_should_retry)
    async def _create_task(self, request: ImageGenerationRequest) -> str:
        """创建图片生成任务（带重试）"""
        # 构建 content：参考图（base64 data URI）+ 文本提示词
        content = []
        for ref in request.reference_images:
            ref_path = Path(ref.path)
            if ref_path.exists():
                content.append({"image": encode_image_to_data_uri(ref_path)})
        content.append({"text": request.prompt})

        # 构建参数
        parameters = {
            "size": self._map_size(request.image_size, request.aspect_ratio),
            "n": 1,
            "watermark": False,
        }
        # T2I 时启用 thinking_mode 提升质量
        if not request.reference_images:
            parameters["thinking_mode"] = True

        payload = {
            "model": self._model,
            "input": {"messages": [{"role": "user", "content": content}]},
            "parameters": parameters,
        }

        # 日志记录请求参数（隐藏 base64 数据）
        log_payload = {
            "model": self._model,
            "input": {
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {"image": "[base64 data]"} if "image" in item else item
                            for item in content
                        ],
                    }
                ]
            },
            "parameters": parameters,
        }
        logger.info("百炼图片任务请求参数: %s", log_payload)

        headers = build_headers(self._api_key, async_mode=True)

        async with aiohttp.ClientSession() as session:
            async with session.post(
                IMAGE_CREATE_URL, json=payload, headers=headers, timeout=aiohttp.ClientTimeout(total=30)
            ) as response:
                resp_json = await response.json()

                if response.status != 200:
                    # 提取阿里云返回的错误信息
                    error_code = resp_json.get("code", "Unknown")
                    error_message = resp_json.get("message", "未知错误")

                    # 日志记录详细信息
                    logger.error("百炼图片任务创建失败: HTTP %d - %s: %s", response.status, error_code, error_message)

                    # 针对内容审核失败提供友好提示
                    if error_code == "DataInspectionFailed":
                        raise RuntimeError(f"内容审核失败：提示词可能包含不适当的内容，请修改后重试。详情：{error_message}")
                    else:
                        raise RuntimeError(f"百炼 API 错误 ({error_code}): {error_message}")

                if "code" in resp_json:
                    raise RuntimeError(f"百炼图片任务创建失败: {resp_json['code']} - {resp_json.get('message')}")

                task_id = resp_json["output"]["task_id"]
                logger.info("百炼图片任务已创建: %s", task_id)
                return task_id

    async def _poll_task(self, task_id: str) -> str:
        """轮询任务状态，返回图片 URL"""
        url = TASK_QUERY_URL.format(task_id=task_id)
        headers = build_headers(self._api_key, async_mode=False)

        for attempt in range(DEFAULT_MAX_POLL_ATTEMPTS):
            await asyncio.sleep(DEFAULT_IMAGE_POLL_INTERVAL)

            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=15)) as response:
                        response.raise_for_status()
                        resp_json = await response.json()
            except Exception as e:
                logger.warning("百炼轮询异常 (attempt %d): %s", attempt + 1, e)
                continue

            output = resp_json.get("output", {})
            status = output.get("task_status")
            logger.debug("百炼任务 %s 状态: %s", task_id, status)

            if status == "SUCCEEDED":
                # 提取第一张图片 URL
                image_url = next(
                    (
                        item["image"]
                        for choice in output.get("choices", [])
                        for item in choice["message"]["content"]
                        if item.get("type") == "image"
                    ),
                    None,
                )
                if not image_url:
                    raise RuntimeError("任务成功但未返回图片 URL")
                logger.info("百炼图片生成成功: %s", image_url)
                return image_url

            elif status in ("FAILED", "CANCELED", "UNKNOWN"):
                error_msg = output.get("message", "未知错误")
                raise RuntimeError(f"百炼图片生成失败: {status} - {error_msg}")

        raise TimeoutError(f"百炼图片生成超时（{DEFAULT_MAX_POLL_ATTEMPTS} 次轮询）")

    @staticmethod
    def _map_size(image_size: str, aspect_ratio: str) -> str:
        """
        将 ArcReel 的 image_size 映射为百炼 size 参数。
        优先使用简写（"1K"/"2K"/"4K"），API 自动适配长宽比。
        """
        if image_size in ("1K", "2K", "4K"):
            return image_size

        # 回退策略：根据 aspect_ratio 推断尺寸
        size_map = {
            ("medium", "1:1"): "1K",
            ("medium", "9:16"): "1K",
            ("large", "1:1"): "2K",
            ("large", "9:16"): "2K",
        }
        return size_map.get((image_size, aspect_ratio), "2K")

    @staticmethod
    async def _download_image(url: str, output_path: Path, *, timeout: int = 60) -> None:
        """从 URL 下载图片到本地文件。"""
        await asyncio.to_thread(output_path.parent.mkdir, parents=True, exist_ok=True)
        async with httpx.AsyncClient() as http_client:
            resp = await http_client.get(url, timeout=timeout)
            resp.raise_for_status()
            await asyncio.to_thread(output_path.write_bytes, resp.content)
