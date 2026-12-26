//! B에 설치할 수신 앱(.tgz)을 만든다.
const FILES: [(&str, &str); 5] = [
    ("default/app.conf", "[install]\nis_configured = true\n\n[ui]\nis_visible = false\nlabel = Replicator Receiver\n\n\
                          [launcher]\nversion = 1.0.0\ndescription = Restores the original sourcetype of replicated events\n"),
    ("default/props.conf", "# 복제 이벤트는 rep_in으로 들어와 원래 sourcetype의 인덱싱 변환을 다시 거치지 않는다\n\
                            [rep_in]\nTRANSFORMS-rep = rep_restore\n"),
    ("default/transforms.conf", "[rep_restore]\nINGEST_EVAL = sourcetype=rep_st, rep_st:=null()\n"),
    ("default/fields.conf", "[rep_id]\nINDEXED = true\n\n[rep_src]\nINDEXED = true\n\n[rep_job]\nINDEXED = true\n\n"),
    ("metadata/default.meta", "[]\naccess = read : [ * ], write : [ admin ]\nexport = system\n"),
];

pub fn build() -> std::io::Result<Vec<u8>> {
    let mut t = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default()));
    for (path, text) in FILES {
        let mut h = tar::Header::new_gnu();
        h.set_size(text.len() as u64);
        h.set_mode(0o644);
        t.append_data(&mut h, format!("replicator_receiver/{path}"), text.as_bytes())?;
    }
    t.into_inner()?.finish()
}
