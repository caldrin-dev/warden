import glob,json,os,re,statistics as st,subprocess,sys,threading,time,uuid
n=int(sys.argv[1]); root=os.environ['PGHOST']; REPS=int(os.environ.get('REPS','15'))
files=[f for f in sorted(glob.glob('crates/broker/postgres/0*.sql')) if os.path.basename(f)[:4] not in('0002','0024')]
env={k:v for k,v in os.environ.items() if not k.startswith('MALLOC')}
def script(s):
    out=['\\timing on',f'BEGIN; CREATE SCHEMA {s}; SET LOCAL search_path = {s}, pg_catalog, pg_temp;']
    for f in files:
        out.append('\\echo == '+os.path.basename(f))
        out.append(open(f).read().replace('pg_catalog, warden, pg_temp',f'pg_catalog, {s}, pg_temp'))
    return '\n'.join(out+['\\echo == commit','COMMIT;'])
def psql(slot,inp,db='postgres'): return subprocess.run(['psql','-h',f'{root}/{slot}','-d',db,'-Xq','-v','ON_ERROR_STOP=1','-f','-'],input=inp,capture_output=True,text=True,check=True,env=env).stdout
def parse(o):
    r={};c='begin'
    for l in o.splitlines():
        if l.startswith('== '): c=l[3:]
        m=re.match(r'Time: ([\d.]+)',l)
        if m: r[c]=r.get(c,0)+float(m[1])
    return r
res=[]
MODE=os.environ.get('MODE','same')
def work(slot):
    if MODE!='same': return work_new(slot)
    for _ in range(REPS):
        s='warden_'+uuid.uuid4().hex
        a=parse(psql(slot,script(s)))
        res.append(a); psql(slot,f'SET client_min_messages=warning; DROP SCHEMA {s} CASCADE;')
def work_new(slot):
    strat=os.environ.get('STRAT','wal_log')
    for _ in range(REPS):
        d='own_'+uuid.uuid4().hex; s='warden_'+uuid.uuid4().hex
        c=parse(psql(slot,f'\\timing on\nCREATE DATABASE {d} TEMPLATE template0 STRATEGY {strat};'))['begin']
        if 'warm' in MODE: psql(slot,'SELECT count(*) FROM pg_class;',d)
        if 'hot' in MODE: psql(slot,'SELECT sum(pg_relation_size(oid)) FROM pg_class; SELECT count(*) FROM pg_attribute; SELECT count(*) FROM pg_depend; SELECT count(*) FROM pg_proc; SELECT count(*) from pg_type;',d)
        t=time.time(); o=psql(slot,script(s),d); wall=(time.time()-t)*1000
        a=parse(o); a['create']=0; res.append(a); extra.setdefault('create db',[]).append(c); extra.setdefault('psql wall',[]).append(wall)
        b=parse(psql(slot,script('warden_'+uuid.uuid4().hex),d)); extra.setdefault('second schema, new session',[]).append(sum(b.values()))
        extra.setdefault('drop db',[]).append(parse(psql(slot,f'\\timing on\nDROP DATABASE {d};'))['begin'])
extra={}
if os.environ.get('PERF'):
    many='\n'.join(script('warden_'+uuid.uuid4().hex).replace('\\timing on','') for _ in range(40))
    p=subprocess.Popen(['psql','-h',f'{root}/0','-Xq','-v','ON_ERROR_STOP=1','-f','-'],stdin=subprocess.PIPE,text=True,stdout=subprocess.DEVNULL,env=env)
    t=threading.Thread(target=lambda:(p.stdin.write(many),p.stdin.close()));t.start();time.sleep(.6)
    pid=subprocess.run(['psql','-h',f'{root}/0','-XqAt','-c',"select pid from pg_stat_activity where backend_type='client backend' and pid<>pg_backend_pid()"],capture_output=True,text=True).stdout.split()[0]
    perf=(glob.glob('/usr/lib/linux-tools*/*/perf')+glob.glob('/usr/lib/linux-tools-*/perf')+['perf'])[0]
    subprocess.run(['sudo',perf,'record','-e','cpu-clock','-F','2000','-g','-p',pid,'-o','/tmp/p.data','--','sleep','4'])
    t.join();p.wait()
    for a in (['--no-children','-g','none'],['--children','-g','none']):
        print(subprocess.run(['sudo',perf,'report','-i','/tmp/p.data','--stdio','--percent-limit','0.8','--sort','symbol',*a],capture_output=True,text=True).stdout[:9000])
    sys.exit()
ts=[threading.Thread(target=work,args=(s,)) for s in range(n)]
[t.start() for t in ts];[t.join() for t in ts]
tot=[sum(r.values()) for r in res]
print('CONFIG',os.environ['LABEL'],'total median',round(st.median(tot),1),'p90',round(sorted(tot)[int(.9*len(tot))],1))
print('   ',{k:round(st.median(v),1) for k,v in extra.items()})
if os.environ['LABEL'] in('four','four-new'):
    print('  '.join(f'{k[:4]}={st.median([r[k] for r in res]):.1f}' for k in res[0]))
