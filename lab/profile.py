import re,sys
r=sys.argv[1]+'/'
p=r+'scripts/postgres-test.sh';s=open(p).read()
s=s.replace("-c plan_cache_mode=force_generic_plan ${3:-}","-c plan_cache_mode=force_generic_plan -c log_min_duration_statement=0 -c log_connections=on -c log_disconnections=on -c log_line_prefix='@%m|%p|%a|%d| ' ${3:-}")
assert s.endswith('fi\n"$@"\n')
s=s[:-len('"$@"\n')]+"""rc=0
"$@" || rc=$?
grep '^@' "$root/log" | cut -c1-260 | gzip >"$PROFILE_OUT"
exit $rc
"""
open(p,'w').write(s)
p=r+'scripts/postgres-slot.sh';s=open(p).read()
s=s.replace('exec "$@"','PGAPPNAME=$(printf %s "${NEXTEST_TEST_NAME:-list}" | tail -c 62)\nexport PGAPPNAME\nexec "$@"');open(p,'w').write(s)
p=r+'crates/broker/src/testkit.rs';s=open(p).read()
s=s.replace('"PGDATABASE", "SSL_CERT_FILE"]','"PGDATABASE", "SSL_CERT_FILE", "PGAPPNAME"]');open(p,'w').write(s)
