#!/bin/bash
# 컨테이너 하나를 역할(cm·idx·sh)에 맞게 설정하고 Splunk를 켠다. 시험 전용.
set -e
H=/opt/splunk; L=$H/etc/system/local; NAME=$(cat /etc/hostname); C=${NAME%%-*}
if [ ! -f $H/etc/.ready ]; then
  cp -a /opt/splunk-etc/. $H/etc/; mkdir -p $L
  printf '[user_info]\nUSERNAME = admin\nPASSWORD = %s\n' "$ADMIN_PW" > $L/user-seed.conf
  printf '[settings]\nstartwebserver = 0\n' > $L/web.conf
  cat > $L/server.conf <<X
[general]
serverName = $NAME
pass4SymmKey = $CLUSTER_KEY
[kvstore]
disabled = $([ $ROLE = sh ] && echo false || echo true)
[diskUsage]
minFreeSpace = 500
[teleport_supervisor]
disabled = true
[clustering]
pass4SymmKey = $CLUSTER_KEY
X
  case $ROLE in
  cm)
    printf 'mode = manager\nreplication_factor = 2\nsearch_factor = 2\n' >> $L/server.conf
    M=$H/etc/manager-apps/_cluster/local; mkdir -p $M
    for i in rep_main rep_test; do
      printf '[%s]\nhomePath = $SPLUNK_DB/%s/db\ncoldPath = $SPLUNK_DB/%s/colddb\nthawedPath = $SPLUNK_DB/%s/thaweddb\nrepFactor = auto\nmaxDataSize = 20\n\n' $i $i $i $i
    done > $M/indexes.conf
    cat > $M/props.conf <<'X'
[t_log]
SHOULD_LINEMERGE = false
TIME_FORMAT = %Y-%m-%d %H:%M:%S.%3N %z
SEDCMD-a = s/pw=(\S+)/pw=\1#/
[t_csv]
INDEXED_EXTRACTIONS = csv
TIMESTAMP_FIELDS = ts
TIME_FORMAT = %Y-%m-%d %H:%M:%S
KV_MODE = none
SHOULD_LINEMERGE = false
[t_json]
INDEXED_EXTRACTIONS = json
KV_MODE = none
TIMESTAMP_FIELDS = ts
TIME_FORMAT = %Y-%m-%dT%H:%M:%S%z
X
    printf '[splunktcp://9997]\n' > $M/inputs.conf
    if [ $C = b ]; then
      printf '[http]\ndisabled = 0\nenableSSL = 1\n[http://rep]\ntoken = %s\nindexes = rep_main,rep_test\nindex = rep_test\n[http://ack]\ntoken = %s\nindexes = rep_main,rep_test\nindex = rep_test\nuseACK = 1\n' $HEC_TOKEN $ACK_TOKEN >> $M/inputs.conf
      cp -r /cluster/receiver/replicator_receiver $H/etc/manager-apps/
    fi ;;
  idx)
    printf 'mode = peer\nmanager_uri = https://%s-cm:8089\n[replication_port://9887]\n' $C >> $L/server.conf
    if [ $C = a ]; then
      $H/bin/python3 /cluster/gen.py /tmp/gen ${NAME: -1}
      for t in log csv json; do printf '[monitor:///tmp/gen/%s.txt]\nindex = rep_main\nsourcetype = t_%s\nhost = src-%s\n' $t $t $NAME; done > $L/inputs.conf
    fi ;;
  sh)
    printf 'mode = searchhead\nmanager_uri = https://%s-cm:8089\n' $C >> $L/server.conf
    printf '[tcpout]\ndefaultGroup = p\n[tcpout:p]\nserver = %s-idx1:9997,%s-idx2:9997\n[indexAndForward]\nindex = false\n' $C $C > $L/outputs.conf
    # 관리자가 아닌 계정으로도 되는지 본다
    printf '[role_replicator]\nsrchIndexesAllowed = rep_main;rep_test\nsearch = enabled\nrun_walklex = enabled\n[role_min]\nsrchIndexesAllowed = rep_main;rep_test\nsearch = enabled\n' > $L/authorize.conf ;;
  esac
  touch $H/etc/.ready
fi
# 시험에 필요 없는 앱을 꺼서 부하를 줄인다
for x in splunk_secure_gateway splunk_instrumentation splunk_assist; do
  [ -d $H/etc/apps/$x ] && mkdir -p $H/etc/apps/$x/local && printf '[install]\nstate = disabled\n' > $H/etc/apps/$x/local/app.conf
done
T=""; [ "${SPLUNK_VER%%.*}" -ge 10 ] && T="--accept-sgt-current-at-splunk-com"
$H/bin/splunk start --accept-license $T --answer-yes --no-prompt
$H/bin/splunk stop $T >/dev/null 2>&1 || true
# 10.4는 Rosetta에서 백그라운드로 돌리면 죽어서 앞에서 실행한다.
# 클러스터 번들을 받아 스스로 재시작할 때도 이 반복문이 다시 켠다.
trap 'kill -TERM $P; wait $P; exit 0' TERM
while true; do
  # 스스로 재시작해 이미 떠 있으면 또 켜지 않는다
  if (exec 3<>/dev/tcp/127.0.0.1/8089) 2>/dev/null; then sleep 5; continue; fi
  sleep 10; if (exec 3<>/dev/tcp/127.0.0.1/8089) 2>/dev/null; then continue; fi
  rm -f $H/var/run/splunk/splunkd.pid
  $H/bin/splunk cmd splunkd -p 8089 start --nodaemon & P=$!
  wait $P || true; sleep 2
done
