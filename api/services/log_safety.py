"""Ghi lỗi vào log server mà không kéo theo secret hay nội dung file."""
from scanner.cloud_ai import redact_text_basic


def safe_exc(exc: BaseException) -> str:
    """Loại lỗi + dòng đầu của thông điệp đã che secret, tối đa 300 ký tự.
    Các dòng sau bị bỏ: SQLAlchemy để tham số (nội dung chat) ở đó."""
    first_line = (str(exc).splitlines() or [""])[0]
    return f"{type(exc).__name__}: {redact_text_basic(first_line)}"[:300]
