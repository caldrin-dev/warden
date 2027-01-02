"""Lab only: times copies of the prepared database."""
import os,re,subprocess,threading,uuid,statistics as st
root=os.environ['PGHOST']; slots=int(os.environ['NEXTEST_TEST_THREADS'])
def q(slot,*a,db='postgres'):
    return subprocess.run(['psql','-h',f'{root}/{slot}','-d',db,'-XqAt','-v','ON_ERROR_STOP=1',*a],capture_output=True,text=True,check=True).stdout
res={}
def setup(s):
    q(s,'-c','CREATE DATABASE ready_vac TEMPLATE testkit_ready')
    q(s,'-c','VACUUM (FULL, ANALYZE)',db='ready_vac')
    q(s,'-c','CREATE DATABASE ready_small TEMPLATE ready_vac')
    q(s,'-c','SET allow_system_table_mods=on','-c','truncate pg_description','-c','delete from pg_collation where oid>950','-c','drop schema information_schema cascade','-c','VACUUM FULL',db='ready_small')
    q(s,'-c','CHECKPOINT','-c','CHECKPOINT')
    for d in ('ready_vac','ready_small','testkit_ready'): q(s,'-c','select 1',db=d)
def work(s):
    for r in range(15):
        for d in ('testkit_ready','ready_vac','ready_small'):
            n='warden_'+uuid.uuid4().hex
            out=q(s,'-c','\\timing on','-c',f'CREATE DATABASE {n} TEMPLATE {d} STRATEGY FILE_COPY')
            q(s,'-c','create table x(a int primary key)','-c','insert into x values(1)',db=n)
            out+=q(s,'-c','\\timing on','-c',f'DROP DATABASE {n}')
            res.setdefault(d,[]).append([float(x) for x in re.findall(r'Time: ([\d.]+) ms',out)])
for s in range(slots): setup(s)
ts=[threading.Thread(target=work,args=(s,)) for s in range(slots)]
[t.start() for t in ts];[t.join() for t in ts]
print('CONFIG',os.environ.get('LABEL',''))
for d,v in res.items():
    print(f'{d:16} size',q(0,'-c',f"select pg_database_size('{d}')").strip(),' create/drop med',' '.join(f'{st.median(x):6.1f}' for x in zip(*v)),' p90',' '.join(f'{sorted(x)[int(.9*len(x))]:6.1f}' for x in zip(*v)))
