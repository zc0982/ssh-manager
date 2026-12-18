"""Agent HTTP 异常格式化与客户端清理工具。"""
import httpx


def format_error(e: Exception) -> str:
    """格式化网络或运行时异常，确保无消息的 httpx/OS 异常也保留异常类名。"""
    msg = str(e).strip()
    if isinstance(e, (httpx.HTTPError, OSError)):
        return f"{type(e).__name__}: {msg}" if msg else type(e).__name__
    return msg or type(e).__name__


def close_client(client: httpx.Client | None) -> None:
    """安全关闭 HTTP 客户端并忽略关闭过程中的异常。"""
    if client is None:
        return
    try:
        client.close()
    except Exception:
        pass
