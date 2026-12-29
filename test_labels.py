import io,pathlib,subprocess,sys,tarfile,tempfile
from qemu.labelled import Root,Entry
root=Root.__new__(Root)
labels={'usr/sbin/tee-supplicant':'ocu_supp_exec_t','opt/ocu/ocu_example':'ocu_app_exec_t'}
root.entries={n:Entry(n,[i,0o100755,0,0,1,0,1,0,0,0,0,0,0],b'x') for i,n in enumerate(labels,1)}
buf=io.BytesIO()
root.write_tar(buf)
buf.seek(0)
with tarfile.open(fileobj=buf) as t:
    for n,label in labels.items():
        assert t.getmember(n).pax_headers['SCHILY.xattr.security.selinux']=='user_u:object_r:'+label
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d)/'policy'
    p.write_text('type base_t;\nrole base_r types { base_t };\nuser user_u roles { base_r };\ngenfscon proc / user_u:object_r:base_t\n')
    subprocess.run([sys.executable,'qemu/policy.py',p],check=True)
    s=p.read_text()
    for name in ('app','supp'):
        assert f'type_transition base_t ocu_{name}_exec_t:process ocu_{name}_t;' in s
    assert 'fs_use_xattr squashfs ' in s
    assert 'allow base_t ocu_priv_t:chr_file { getattr relabelto };' in s
print('PASS PAX labels and generated SELinux transition rules')
