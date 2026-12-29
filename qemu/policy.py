import re,sys,pathlib
p=pathlib.Path(sys.argv[1])
s=p.read_text()
types='ocu_app_t ocu_supp_t ocu_app_exec_t ocu_supp_exec_t ocu_tee_t ocu_priv_t'
assert 'type base_t;' in s and 'role base_r types { base_t };' in s
s=s.replace('type base_t;', 'type base_t;\n'+'\n'.join('type '+t+';' for t in types.split()))
s=s.replace('role base_r types { base_t };','role base_r types { base_t ocu_app_t ocu_supp_t };')
s=re.sub(r'^fs_use_\w+ (squashfs|devtmpfs) .*$', '',s,flags=re.M)
s=re.sub(r'^genfscon (squashfs|devtmpfs) .*$', '',s,flags=re.M)
rules=[]
s=re.sub(r"^allow base_t base_t:security .*;$","allow base_t base_t:security { compute_av compute_create check_context read_policy };",s,flags=re.M)
for k in ('app','supp'):
 d='ocu_'+k+'_t'; x='ocu_'+k+'_exec_t'
 rules.extend([f'type_transition base_t {x}:process {d};',f'allow base_t {d}:process {{ transition sigchld getattr signal signull }};',f'allow base_t {d}:dir {{ search getattr open read }};',f'allow base_t {d}:file {{ read getattr open }};',f'allow base_t {d}:lnk_file {{ read getattr }};',f'allow base_t {x}:file {{ read open getattr execute map }};',f'allow {d} {x}:file {{ entrypoint read open getattr execute map }};',f'allow {d} {d}:process {{ fork sigchld signal signull getattr getsched setsched getcap setcap setrlimit }};',f'allow {d} base_t:process sigchld;',f'allow {d} base_t:fd use;'])
 for cl in 'file dir lnk_file chr_file fifo_file sock_file filesystem tcp_socket udp_socket unix_stream_socket unix_dgram_socket netlink_route_socket netif node socket'.split():
  rules.append(f'allow {d} {{ base_t {d} }}:{cl} *;')
 rules.append(f'allow base_t {d}:process2 nnp_transition;')

for t in ('ocu_tee_t','ocu_priv_t'):
 rules+= [f'allow base_t {t}:chr_file {{ getattr relabelto }};',f'allow {t} base_t:filesystem associate;']
rules+=['allow ocu_app_t ocu_tee_t:chr_file { read write open ioctl getattr map };','allow ocu_supp_t ocu_priv_t:chr_file { read write open ioctl getattr map };']
rules.extend(['allow ocu_app_t base_t:packet { send recv };',
              'allow ocu_app_t base_t:peer recv;'])
s=s.replace('user user_u roles', '\n'.join(rules)+'\nuser user_u roles',1)
assert 'type_transition' in s
i=s.index('genfscon ')
i=s.rfind('\n',0,i)+1
s=s[:i]+'fs_use_xattr squashfs user_u:object_r:base_t;\nfs_use_xattr devtmpfs user_u:object_r:base_t;\n'+s[i:]
p.write_text(s)
