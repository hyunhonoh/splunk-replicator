#!/bin/bash
# 사용법: SPLUNK_ACCEPT=yes ./up.sh 9.4.18   (Splunk 라이선스와 General Terms에 직접 동의한 경우에만)
set -e; cd "$(dirname "$0")"
[ "$SPLUNK_ACCEPT" = yes ] || { echo "Splunk 약관에 동의하면 SPLUNK_ACCEPT=yes 를 넣어 실행하세요"; exit 1; }
u() { python3 -c 'import uuid;print(uuid.uuid4())'; }
printf 'SPLUNK_VER=%s\nADMIN_PW=%s\nCLUSTER_KEY=%s\nHEC_TOKEN=%s\nACK_TOKEN=%s\n' "$1" "Aa1-$(u)" "$(u)" "$(u)" "$(u)" > .env; chmod 600 .env
rm -rf receiver; mkdir receiver
python3 -c "import sys;sys.path.insert(0,'../..');import receiver;sys.stdout.buffer.write(receiver.build())" | tar xz -C receiver
docker --context "${CTX:-colima-splrep}" compose -p splrep up -d
