from src.detection.smoke import health_check

def test_health_check():
    result = health_check()
    assert result["status"] == "ok"
    assert result["component"] == "detection"
