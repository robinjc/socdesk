from pathlib import Path
import httpx
from socdesk.loganalyst import analyse
from socdesk.redact import redact
from socdesk.router import Router
def test_redaction():
 out,_=redact("password=Hunter2 from 10.0.0.5 mail a@b.com")
 assert "Hunter2" not in out and "10.0.0.5" not in out and "a@b.com" not in out
def test_brute_force_rule():
 assert "HIGH" in analyse(Path("samples/auth.log").read_text())[0]
def make(handler,tmp_path):
 return Router(db=str(tmp_path/"t.db"),client=httpx.Client(transport=httpx.MockTransport(handler)))
def test_private_never_calls_cloud(tmp_path):
 def handler(req):
  assert req.url.port==11434
  raise httpx.ConnectError("down",request=req)
 assert make(handler,tmp_path).ask("q","d")["provider"]=="none"
