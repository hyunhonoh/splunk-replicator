"""시험용: 복제기 프로그램을 띄우고 화면과 같은 API로 다룬다.
REP_SERVER로 다른 프로그램을 시험할 수 있다(기본: target/release/splunk-replicator)."""
import atexit
import http.client
import json
import os
import re
import shlex
import socket
import subprocess
import tempfile
import time

from splunk import Splunk, SplunkError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = shlex.split(os.environ.get("REP_SERVER") or shlex.quote(os.path.join(ROOT, "target", "release", "splunk-replicator")))


class App:
    def __init__(self, folder=None):
        self.folder = folder or tempfile.mkdtemp()
        with socket.create_server(("127.0.0.1", 0)) as s:
            self.port = s.getsockname()[1]
        self.proc = subprocess.Popen([*SERVER, "--no-open", "--port", str(self.port), "--data", self.folder], stdout=subprocess.DEVNULL)
        atexit.register(self.close)
        for _ in range(100):
            try:
                self.token = re.search(r'T="([^"]+)"', self.http("GET", "/")[1].decode())[1]
                return
            except OSError:
                time.sleep(0.1)
        raise SystemExit("복제기가 뜨지 않았습니다")

    def http(self, method, path, body=None, **head):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=600)
        try:
            c.request(method, path, body, {k.replace("_", "-"): v for k, v in head.items()})
            r = c.getresponse()
            return r.status, r.read()
        finally:
            c.close()

    def close(self):
        self.proc.terminate()
        self.proc.wait(30)

    def crash(self):
        self.proc.kill()
        self.proc.wait()

    def call(self, name, d):
        status, r = self.http("POST", "/api/" + name, json.dumps(d), X_Token=self.token, Content_Type="application/json")
        r = json.loads(r)
        if status != 200:
            raise SplunkError(r["error"])
        return r

    def __getattr__(self, name):
        return lambda d=None: self.call(name, d or {})

    def connect(self, d):
        self.a, self.b = (Splunk(x["url"], x.get("user", ""), x.get("password", ""), x.get("token", ""), x["verify"]) for x in (d["a"], d["b"]))
        return self.call("connect", d)

    def running(self):
        return any(j["status"] == "running" for j in self.state()["jobs"])

    def again(self, name, d):
        """멈춘 직후에는 아직 정리 중일 수 있어 잠시 다시 해 본다."""
        for _ in range(20):
            try:
                return self.call(name, d)
            except SplunkError as e:
                if "멈추세요" not in str(e):
                    raise
                time.sleep(0.3)
        return self.call(name, d)

    def retry(self, d):
        return self.again("retry", d)

    def recheck(self, d):
        return self.again("recheck", d)


def servers(s, index):
    return sorted({r["server"] for r in s.rows("| eventcount summarize=false index=" + index) if r.get("server")})
