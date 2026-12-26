"""B에 설치할 수신 앱(.tgz)을 만든다."""
import io
import tarfile

FILES = {
    "default/app.conf": "[install]\nis_configured = true\n\n[ui]\nis_visible = false\nlabel = Replicator Receiver\n\n"
                        "[launcher]\nversion = 1.0.0\ndescription = Restores the original sourcetype of replicated events\n",
    "default/props.conf": "# 복제 이벤트는 rep_in으로 들어와 원래 sourcetype의 인덱싱 변환을 다시 거치지 않는다\n"
                          "[rep_in]\nTRANSFORMS-rep = rep_restore\n",
    "default/transforms.conf": "[rep_restore]\nINGEST_EVAL = sourcetype=rep_st, rep_st:=null()\n",
    "default/fields.conf": "".join("[%s]\nINDEXED = true\n\n" % f for f in ("rep_id", "rep_src", "rep_job")),
    "metadata/default.meta": "[]\naccess = read : [ * ], write : [ admin ]\nexport = system\n",
}


def build():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for path, text in FILES.items():
            data = text.encode()
            i = tarfile.TarInfo("replicator_receiver/" + path)
            i.size, i.mode = len(data), 0o644
            t.addfile(i, io.BytesIO(data))
    return buf.getvalue()
