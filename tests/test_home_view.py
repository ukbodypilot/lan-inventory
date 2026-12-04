"""ROUTER_WEB_HOME_VIEW: who may view without a login."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from router_web import home_visitor  # noqa: E402

H = {"Host": "192.0.2.5:8480"}


def test_home_view():
    assert home_visitor("192.168.1.20", H)
    assert home_visitor("100.100.1.2", H)
    assert not home_visitor("8.8.8.8", H)
    assert not home_visitor("192.168.1.20", {"Host": "evil.example.com:8480"})
    assert not home_visitor("192.168.1.20", dict(H, Origin="http://evil.example.com"))
    assert home_visitor("192.168.1.20", dict(H, Origin="http://192.0.2.5:8480"))


if __name__ == "__main__":
    test_home_view()
    print("ok test_home_view")
