"""[#130 F2] GCP/Vertex project ID không hợp lệ phải cho MÃ LỖI RIÊNG (BAD_VERTEX_PROJECT) khi LƯU,
để UI báo đúng 'GCP project ID không hợp lệ' thay vì 'Base URL không hợp lệ'."""
import json
import pathlib

import pytest

from api.services import ai_provider_params as pp
from api.services.url_guard import BAD_BASE_URL, BAD_VERTEX_PROJECT, UrlRejected


@pytest.mark.parametrize("proj", ["proj abc", "Proj-ABC", "1proj-abc", "proj-", "p" * 31, "proj@evil", "p/../x", ""])
def test_check_gcp_project_uses_distinct_code(proj):
    with pytest.raises(UrlRejected) as ei:
        pp.check_gcp_project(proj)
    assert ei.value.code == BAD_VERTEX_PROJECT
    assert str(ei.value).startswith(BAD_VERTEX_PROJECT + ":")       # str() là nguồn mã cho UI ở đường lưu
    assert not str(ei.value).startswith(BAD_BASE_URL + ":")


def test_validate_section_vertex_bad_project_surfaces_code():
    with pytest.raises(UrlRejected) as ei:
        pp.validate_section("vertex", {"project": "bad project", "location": "us-central1"})
    assert ei.value.code == BAD_VERTEX_PROJECT


def test_valid_project_passes_and_base_url_still_bad_base_url():
    assert pp.check_gcp_project("proj-abc123") == "proj-abc123"
    # Lỗi base URL thường vẫn giữ BAD_BASE_URL (không bị đổi nhầm).
    with pytest.raises(UrlRejected) as ei:
        pp.check_azure_endpoint("https://evil.com")
    assert ei.value.code == BAD_BASE_URL


def test_i18n_has_code_bad_vertex_project():
    root = pathlib.Path(__file__).resolve().parents[1] / "web" / "i18n"
    for name in ("ai.en.json", "ai.vi.json"):
        d = json.loads((root / name).read_text(encoding="utf-8"))
        assert d.get("code.BAD_VERTEX_PROJECT"), f"{name} thiếu code.BAD_VERTEX_PROJECT"
