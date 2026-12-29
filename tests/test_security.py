# tests/test_security.py
"""Security 模块手动测试脚本"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fsc_web_demo.security import obfuscate, deobfuscate, mask_basic_auth, mask_jwt, mask_password


def test_obfuscate_roundtrip():
    plain = "dummy-secret"
    enc = obfuscate(plain)
    assert enc != plain, "obfuscated should differ from plain"
    dec = deobfuscate(enc)
    assert dec == plain, "deobfuscate should restore original"
    print("test_obfuscate_roundtrip PASSED")


def test_mask_basic_auth():
    result = mask_basic_auth("sample-header-" + "x" * 12)
    assert "****masked****" in result, "should contain masked marker"
    print("test_mask_basic_auth PASSED")


def test_mask_jwt():
    token = "sample-token-" + "x" * 40
    result = mask_jwt(token)
    assert "***masked***" in result
    assert result[:20] == token[:20]
    print("test_mask_jwt PASSED")


def test_mask_password():
    assert mask_password("anything") == "********"
    print("test_mask_password PASSED")


if __name__ == "__main__":
    test_obfuscate_roundtrip()
    test_mask_basic_auth()
    test_mask_jwt()
    test_mask_password()
    print("All security tests PASSED")
