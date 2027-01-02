"""Lab only: times ways to make a test's database, one client per slot's server at once."""
import os,re,subprocess,sys,threading,uuid,statistics as st
root=os.environ['PGHOST']; slots=int(os.environ['NEXTEST_TEST_THREADS'])
REPS=int(os.environ.get('REPS','12'))
def q(slot,*a,db='postgres',inp=None):
    return subprocess.run(['psql','-h',f'{root}/{slot}','-d',db,'-XqAt','-v','ON_ERROR_STOP=1',*a],input=inp,capture_output=True,text=True,check=True).stdout
def name(): return 'warden_'+uuid.uuid4().hex
src=q(0,'-c',"select prosrc from pg_proc where proname='make_state'")
body=src[src.index('$snapshot$')+10:src.rindex('$snapshot$')]
seed=re.search(r'warden_[0-9a-f]{32}',body)[0]
def nocomment(b): return re.sub(r'(?m)^--.*\n|^\n','',b)
def split(b):
    # statements, aware of $$ bodies
    out=[];cur='';dd=False
    for line in nocomment(b).split('\n'):
        cur+=line+'\n'
        if line.count('$$')%2: dd=not dd
        if line.endswith(';') and not dd: out.append(cur);cur=''
    return out
S=split(body)
def inline(fks):
    """Put the constraints in CREATE TABLE where they can be."""
    tables={};order=[];rest=[];cons={}
    for s in S:
        m=re.match(r'ALTER TABLE ONLY (\S+)\n\s+ADD (CONSTRAINT \S+ (PRIMARY|UNIQUE|FOREIGN).*);',s,re.S)
        c=re.match(r'CREATE TABLE (\S+) \(',s)
        if c: tables[c[1]]=s;order.append(c[1]);rest.append(('T',c[1]))
        elif m and (m[3]!='FOREIGN'): cons.setdefault(m[1],[]).append(m[2].strip())
        else: rest.append(('S',s))
    out=[]
    for k,v in rest:
        if k=='S': out.append(v);continue
        t=tables[v]
        if v in cons: t=t.rstrip().removesuffix(');').rstrip()+',\n    '+',\n    '.join(cons[v])+'\n);\n'
        out.append(t)
    return out
def batch_fk(stmts):
    """One ALTER TABLE per table for its foreign keys."""
    out=[];f={}
    for s in stmts:
        m=re.match(r'ALTER TABLE ONLY (\S+)\n\s+(ADD CONSTRAINT \S+ FOREIGN.*);',s,re.S)
        if m: f.setdefault(m[1],[]).append(m[2].strip())
        else: out.append(s)
    return out+[f'ALTER TABLE ONLY {t}\n {",".join(a)};\n' for t,a in f.items()]
kinds=lambda *ks:[s for s in S if not any(re.search(k,s) for k in ks)]
V={'current':body,'nocomment':''.join(S),'inline':''.join(inline(0)),'inline+batchfk':''.join(batch_fk(inline(0))),
 'no-fk':''.join(kinds('FOREIGN KEY')),'no-fk-no-index':''.join(kinds('FOREIGN KEY','^CREATE (UNIQUE )?INDEX')),
 'tables-only':''.join(s for s in S if re.match('CREATE (SCHEMA|TABLE|FUNCTION)',s))}
def setup(slot):
    for k,b in V.items():
        q(slot,'-f','-',inp=f'''CREATE FUNCTION testkit_snapshot."{k}"(destination text) RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp SET check_function_bodies = off AS $f$ BEGIN EXECUTE replace($s${b}$s$, '{seed}', destination); END; $f$;''')
    q(slot,'-c','CREATE DATABASE ready')
    n=name(); q(slot,'-f','-',db='ready',inp='SET check_function_bodies=off;'+body.replace(seed,n))
def cpu(pid):
    try: return int(open(f'/proc/{pid}/schedstat').read().split()[0])/1e6
    except OSError: return 0
def one(slot,res,label,cmds,db='postgres',pre=()):
    a=[]
    for c in pre: a+=['-c',c]
    a+=['-c','\\timing on']
    for c in cmds: a+=['-c',c]
    out=q(slot,*a,db=db); t=[float(x) for x in re.findall(r'Time: ([\d.]+) ms',out)]
    res.setdefault(label,[]).append(t)
def work(slot,res):
    for r in range(REPS):
        for k in V:
            one(slot,res,k,[f"SELECT testkit_snapshot.\"{k}\"('{name()}')"])
        for strat in ('wal_log','file_copy'):
            d=name()
            one(slot,res,'db-'+strat,[f'CREATE DATABASE {d} TEMPLATE ready STRATEGY {strat}'])
            one(slot,res,'db-'+strat+'-first-query',['select count(*) from pg_class','select count(*) from pg_class'],db=d)
            one(slot,res,'db-drop-after-'+strat,[f'DROP DATABASE {d}'])
        one(slot,res,'old-first-query',['select count(*) from pg_class','select count(*) from pg_class'])
res={}
for s in range(slots): setup(s)
ts=[threading.Thread(target=work,args=(s,res)) for s in range(slots)]
[t.start() for t in ts];[t.join() for t in ts]
print('CONFIG',os.environ.get('LABEL',''),q(0,'-c','select version()').strip()[:40])
for k,v in res.items():
    print(f'{k:34}',' '.join(f'{st.median(x):7.1f}' for x in zip(*v)),' p90 ',' '.join(f'{sorted(x)[int(.9*len(x))]:7.1f}' for x in zip(*v)))
