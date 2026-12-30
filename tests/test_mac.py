"""MAC 格式和单播地址校验。"""
import os
import sys
from unittest import TestCase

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
    assert normalize_mac(" 0200.00AB.CDEF ") == "020000abcdef"
    assert normalize_mac("00:00:00:00:00:01") == "000000000001"

    for invalid in ("not-a-mac", "", "00:0c:29", "020000abcdef1234", None):
        with TestCase().assertRaises(ValueError):
            normalize_mac(invalid)

    print("test_normalize PASSED")


def test_validate():
    assert validate_mac("020000abcdef") == (True, "")
    assert validate_mac("020000ABCDEF") == (True, "")
    assert validate_mac("02:00:00:ab:cd:ef") == (True, "")
    assert validate_mac("0200.00ab.cdef") == (True, "")
    assert validate_mac("not-a-mac") == (False, "非法MAC地址格式")
    assert validate_mac("") == (False, "非法MAC地址格式")
    assert validate_mac(None) == (False, "非法MAC地址格式")
    assert validate_mac("00:0c:29") == (False, "非法MAC地址格式")
    assert validate_mac("020000abcdef1234") == (False, "非法MAC地址格式")
    print("test_validate PASSED")


def test_reject_non_unicast_and_malformed_separators():
    for invalid in ("000000000000", "FF:FF:FF:FF:FF:FF", "01-00-5e-00-00-01",
                    "ffff.ffff.fffe", "03:00:00:00:00:01", "02:00-00.ab:cd:ef",
                    ":020000abcdef", "02:0000:ab:cd:ef", "02::00:00:ab:cd:ef",
                    "0200-00ab-cdef", "020000abcdef.", "020000abcdeZ"):
        valid, message = validate_mac(invalid)
        assert not valid and message and invalid not in message
        with TestCase().assertRaises(ValueError) as error:
            normalize_mac(invalid)
        assert str(error.exception) == message
    print("test_reject_non_unicast_and_malformed_separators PASSED")


if __name__ == "__main__":
    from fsc_web_demo.i18n import use_language
    with use_language("zh-CN"):
        test_normalize()
        test_validate()
        test_reject_non_unicast_and_malformed_separators()
        print("All mac tests PASSED")
