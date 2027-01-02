import sys,re,collections
names={};tot=0;inc=collections.Counter();comm=collections.Counter()
keep=re.compile(sys.argv[3]) if len(sys.argv)>3 else None
for l in open(sys.argv[1],errors='replace'):
    if l[0]=='@':
        k,n=l[1:].rstrip('\n').split(' ',1);names[k]=re.sub(r'::h[0-9a-f]{16}$','',n);continue
    h,_,r=l.partition('| ');c=h.split('|')[3]
    fr=r.split()
    if names.get(fr[0],'').startswith(('swapper',)) or c.startswith('swapper'): continue
    if keep and not keep.search(c): continue
    tot+=1;comm[c]+=1
    inc.update(set(fr))
print(tot,comm.most_common(20))
pat=re.compile(sys.argv[2])
agg=collections.Counter()
for k,v in inc.items():agg[names[k]]=max(agg[names[k]],v)
for n,v in agg.most_common(4000):
    if pat.search(n): print(f'{100*v/tot:5.1f} {n[:170]}')
