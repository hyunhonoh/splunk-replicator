"""A 인덱서마다 다른 원본 데이터를 만든다. 시각은 2026-11-10~12에 고르게 퍼진다."""
import datetime
import json
import os
import sys

out, k = sys.argv[1], int(sys.argv[2])
os.makedirs(out, exist_ok=True)
KST = datetime.timezone(datetime.timedelta(hours=9))
T0 = datetime.datetime(2026, 11, 10, tzinfo=KST)
with open(out + "/log.txt", "w") as f:
    for i in range(60000):
        t = T0 + datetime.timedelta(milliseconds=i * 4320 + k)
        f.write("%s.%03d +0900 id=%d-%d user=사용자%d pw=s%d %s\n" % (t.strftime("%Y-%m-%d %H:%M:%S"), t.microsecond // 1000, k, i, i % 50, i, "x" * (i % 300)))
with open(out + "/csv.txt", "w") as f:
    f.write("ts,id,msg,rare\n")
    for i in range(6000):
        t = T0 + datetime.timedelta(seconds=i * 43)
        f.write('%s,%d-%d,"안녕, ""%d""",%s\n' % (t.strftime("%Y-%m-%d %H:%M:%S"), k, i, i, "r" if i == 3000 else ""))
with open(out + "/json.txt", "w") as f:
    for i in range(6000):
        t = T0 + datetime.timedelta(seconds=i * 43)
        f.write(json.dumps({"ts": t.strftime("%Y-%m-%dT%H:%M:%S+0900"), "id": "%d-%d" % (k, i), "u": {"n": i % 9}, "tags": ["a", "b"]}, ensure_ascii=False) + "\n")
