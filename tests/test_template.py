import sys, os, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fsc_web_demo import config as cfg
tmpdir = tempfile.mkdtemp()
cfg.DB_DIR = tmpdir
cfg.DB_PATH = os.path.join(tmpdir, "test.sqlite3")

from fsc_web_demo.storage import init_db, set_setting
from fsc_web_demo.template import list_options, render_setup_redirect
from fsc_web_demo.views import page_setup


def setup():
    init_db()
    import sqlite3
    conn = sqlite3.connect(cfg.DB_PATH)
    conn.execute("DELETE FROM settings")
    conn.commit()
    conn.close()


def test_list_options_escapes_configured_names():
    setup()
    set_setting("demo_list_names", 'Employee,<script>alert(1)</script>,Supplier "Q"')
    html = list_options(selected='Supplier "Q"')
    assert "<script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert 'value="Supplier &quot;Q&quot;" selected' in html
    print("test_list_options_escapes_configured_names PASSED")


def test_setup_page_escapes_saved_values():
    setup()
    set_setting("forescout_server", '"><script>alert(1)</script>')
    set_setting("webapi_username", '" onfocus="alert(1)')
    set_setting("dexapi_username", '<dex>')
    set_setting("demo_list_names", 'Employee,Supplier')
    html = page_setup()
    assert '"><script>alert(1)</script>' not in html
    assert '" onfocus="alert(1)' not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;dex&gt;" in html
    print("test_setup_page_escapes_saved_values PASSED")


def test_setup_redirect_is_fragment_not_full_document():
    html = render_setup_redirect()
    assert "<!DOCTYPE html>" not in html
    assert "未完成初始化配置" in html
    print("test_setup_redirect_is_fragment_not_full_document PASSED")


if __name__ == "__main__":
    test_list_options_escapes_configured_names()
    test_setup_page_escapes_saved_values()
    test_setup_redirect_is_fragment_not_full_document()
    print("All template tests PASSED")
