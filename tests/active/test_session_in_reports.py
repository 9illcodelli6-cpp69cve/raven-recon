"""The operator's session on a page that prints it: in no output and no database of a scan."""
from raven.active.cli import main
from raven.active.http import Resp
from raven.security.redaction import MASK, forget_secret, register_secret

from .lab import Lab

SID, BEARER, SECOND = "CANARYvalue123456", "CANARYbearer99887766", "CANARYsecond445566"


def test_a_session_value_that_a_page_prints_is_in_no_output(tmp_path, capsys):
    def page(r):
        shown = " ".join([r.headers.get("cookie", "").partition("sid=")[2].partition(";")[0], r.headers.get("authorization", "")[7:]])
        return 200, {"Content-Type": "text/html"}, f"<html><body data-s='{shown}'><p>{shown} you searched {r.query.get('q', '')} {shown}</p></body></html>"
    lab = Lab({"/s": page})
    try:
        code = main(["scan", lab.url("/s?q=chair"), "--scope", f"127.0.0.1:{lab.port}", "--allow-private", "--tag", "xss", "--rate", "500",
                     "-H", f"Cookie: lang=en; sid={SID}", "-H", f"Authorization: Bearer {BEARER}", "--identity", f"b=Cookie: sid={SECOND}; lang=en",
                     "--json", str(tmp_path / "o.json"), "--md", str(tmp_path / "o.md"), "--sarif", str(tmp_path / "o.sarif"),
                     "--ledger", str(tmp_path / "book"), "--coverage", str(tmp_path / "c.json")])
    finally:
        lab.close()
    said = capsys.readouterr()
    everything = (said.out + said.err).encode() + b"".join(p.read_bytes() for p in tmp_path.rglob("*") if p.is_file())
    assert code == 1 and b"you searched" in everything
    assert b"CANARY" not in everything and b"NARY" not in everything


def test_an_excerpt_is_masked_before_it_is_cut():
    register_secret(SID)
    try:
        for space in range(60, 100):
            text = f"{SID}{'-' * space}needle{'-' * space}{SID}"
            out = Resp(True, 200, {}, text).snippet("needle")
            assert "needle" in out and not any(SID[i:i + 6] in out for i in range(len(SID) - 5)), space
        assert MASK in Resp(True, 200, {}, f"a {SID} b").snippet()
    finally:
        forget_secret(SID)
