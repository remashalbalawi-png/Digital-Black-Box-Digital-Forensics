import pytest
from pydantic import ValidationError

from app.main import app
from app.schemas.detection import IncidentCaseLink, SensitiveAssetCreate
from app.services.detection import DEFAULT_RULES


def test_stage5_default_detection_rules_are_unique_and_scored():
    codes = [item["code"] for item in DEFAULT_RULES]
    assert len(codes) == len(set(codes))
    assert "FAILED_THEN_SUCCESS" in codes
    assert "SENSITIVE_FILE_ACCESS" in codes
    assert all(1 <= int(item["risk_score"]) <= 100 for item in DEFAULT_RULES)


def test_sensitive_asset_schema_rejects_invalid_score():
    with pytest.raises(ValidationError):
        SensitiveAssetCreate(name="Finance", match_type="PATH_PREFIX", pattern=r"C:\\Finance", risk_score=101)


def test_stage5_routes_are_registered():
    paths = {route.path for route in app.routes}
    assert "/api/v1/detections/incidents" in paths
    assert "/api/v1/detections/assets" in paths
    assert "/api/v1/detections/rules" in paths
    assert "/api/v1/detections/baselines/rebuild" in paths


def test_incident_case_link_payload_is_optional_for_auto_case_creation():
    payload = IncidentCaseLink()
    assert payload.case_id is None
