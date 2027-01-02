# prep.sh <repo> <dir>: one cluster in dir, real migrations, ddl.sql
set -euo pipefail
repo=$1 dir=$2; here=$(cd "$(dirname "$0")" && pwd); bindir=$(pg_config --bindir)
mkdir -p "$dir"; cd "$repo"
export PGHOST=$dir PGDATABASE=postgres PGUSER=warden_test PGPORT=5432
"$bindir/initdb" -D "$dir/data" -U warden_test --auth-host=reject --auth-local=trust -E UTF8 --no-locale >/dev/null
"$bindir/pg_ctl" -D "$dir/data" -l "$dir/log" -o "-k $dir -h ''" -w start >/dev/null
trap '"$bindir/pg_ctl" -D "$dir/data" -m fast -w stop >/dev/null' EXIT
psql="$bindir/psql -XqAt -v ON_ERROR_STOP=1"
$psql -f crates/broker/postgres/0002_catalog.sql -f crates/broker/postgres/0013_federation_kinds.sql
seed=warden_$(printf 'a%.0s' {1..32}); next=()
for f in crates/broker/postgres/[0-9]*.sql; do case ${f##*/} in 0001_*|0002_*|0024_*) ;; *) next+=(-f "$f");; esac; done
awk -v name=$seed '{gsub(/pg_catalog, warden, pg_temp/, "pg_catalog, " name ", pg_temp"); print}' crates/broker/postgres/0001_state.sql |
  $psql -1 -c "CREATE SCHEMA $seed; SET LOCAL search_path = $seed, pg_catalog, pg_temp" -f - "${next[@]}"
dump() { "$bindir/pg_dump" --no-owner --inserts --schema="$1" | awk -v name="$1" '/^\\(un)?restrict /{next} $0=="CREATE SCHEMA " name ";"{f=1} !f||/^SET default_(tablespace|table_access_method) = /{next} {print}'; }
dump $seed >"$dir/base.sql"
awk -f "$here/inline.awk" "$dir/base.sql" >"$dir/inline.sql"
grep -v '^SELECT pg_catalog.setval(.*, 1, false);$' "$dir/inline.sql" >"$dir/noset.sql"
grep -v '^--$' "$dir/noset.sql" | grep -v '^-- Name: ' | grep . >"$dir/lean.sql"
grep -v '^SELECT pg_catalog.setval(.*, 1, false);$' "$dir/base.sql" | awk -f "$here/near.awk" >"$dir/near.sql"
awk '/^CREATE TABLE /{t=$3; sub(/.*\./,"",t); inside=1} /^\);/{inside=0} inside && /^    [a-z_]+ .*NOT NULL/ && !/^    CONSTRAINT/{n=t "_" $1 "_not_null"; if(length(n)<=63) sub(/NOT NULL/, "CONSTRAINT " n " NOT NULL")} {print}' "$dir/near.sql" >"$dir/named.sql"
# keys alone, foreign keys still one by one after
awk -f "$here/keys.awk" "$dir/base.sql" >"$dir/keys.sql"
$psql -c 'CREATE SCHEMA testkit_snapshot'
mk() { { echo "CREATE OR REPLACE FUNCTION testkit_snapshot.$1(destination text) RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp SET check_function_bodies = off AS \$factory\$ BEGIN EXECUTE replace(\$snapshot\$"; cat "$2"; echo "\$snapshot\$, '$seed', destination); END; \$factory\$;"; } | $psql -1 -f -; }
for v in base keys inline noset near named; do
  mk $v "$dir/$v.sql"; c=warden_$(printf '%032d' 7)
  $psql -c "SELECT testkit_snapshot.$v('$c')" >/dev/null
  dump $c | sed "s/$c/$seed/g" | diff - "$dir/base.sql" | head -5; echo "$v: same schema"
  $psql -c "SET client_min_messages=warning; DROP SCHEMA $c CASCADE"
done
$psql -c "SET client_min_messages=warning; DROP SCHEMA $seed CASCADE"
"$bindir/psql" -XqAt -c "select version()"
