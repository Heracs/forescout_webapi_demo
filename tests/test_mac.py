# tests/test_mac.py
"""MAC 模块手动测试脚本"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fsc_web_demo.mac import normalize_mac, validate_mac

def test_normalize():
    assert normalize_mac("020000abcdef") == "020000abcdef"
    assert normalize_mac("020000ABCDEF") == "020000abcdef"
    assert normalize_mac("02:00:00:ab:cd:ef") == "020000abcdef"
    assert normalize_mac("02:00:00:AB:CD:EF") == "020000abcdef"
    assert normalize_mac("02-00-00-ab-cd-ef") == "020000abcdef"
    assert normalize_mac("02-00-00-AB-CD-EF") == "020000abcdef"
    assert normalize_mac("02.00.00.ab.cd.ef") == "020000abcdef"
    assert normalize_mac("02:00-00.ab:cd:ef") == "020000abcdef"

    # invalid input should raise ValueError
    for invalid in ("not-a-mac", "", "00:0c:29", "020000abcdef1234"):
        try:
            normalize_mac(invalid)
            assert False, f"should raise ValueError for '{invalid}'"
        except ValueError:
            pass

    try:
        normalize_mac(None)
        assert False, "should raise ValueError for None"
    except ValueError:
        pass

    print("test_normalize PASSED")

def test_validate():
    assert validate_mac("020000abcdef") == (True, "")
    assert validate_mac("020000ABCDEF") == (True, "")
    assert validate_mac("02:00:00:ab:cd:ef") == (True, "")
    assert validate_mac("02:00-00.ab:cd:ef") == (True, "")
    assert validate_mac("not-a-mac") == (False, "非法MAC地址格式")
    assert validate_mac("") == (False, "非法MAC地址格式")
    assert validate_mac(None) == (False, "非法MAC地址格式")
    assert validate_mac("00:0c:29") == (False, "非法MAC地址格式")
    assert validate_mac("020000abcdef1234") == (False, "非法MAC地址格式")
    print("test_validate PASSED")

if __name__ == "__main__":
    test_normalize()
    test_validate()
    print("All mac tests PASSED")
