# pg_dump of a schema in, the same schema out with every key and identity inside CREATE TABLE.
function emit(table,    i, to, body) {
    state[table] = 1
    for (i = 1; i <= keys[table]; i++) {
        to = target[table, i]
        if (to == "" || to == table) continue
        if (!(to in columns)) exit 1
        if (!(to in state)) emit(to)
    }
    body = columns[table]
    for (i = 1; i <= keys[table]; i++) {
        to = target[table, i]
        # Two tables that name each other: the second key waits for both.
        if (to != "" && to != table && state[to] == 1)
            later = later "ALTER TABLE ONLY " table " ADD " key[table, i] ";\n"
        else
            body = body ",\n    " key[table, i]
    }
    printf "CREATE TABLE %s (\n%s\n);\n%s", table, body, index_of[table]
    state[table] = 2
}
/^CREATE TABLE [^ ]+ \($/ {
    table = $3; order[++tables] = table; body = ""
    while ((more = getline) > 0 && $0 != ");") body = body (body == "" ? "" : "\n") $0
    if (more <= 0) exit 1
    columns[table] = body
    next
}
/^ALTER TABLE ONLY [^ ]+$/ {
    table = $4
    if (getline <= 0 || !sub(/^    ADD /, "") || !sub(/;$/, "")) exit 1
    key[table, ++keys[table]] = $0
    if (match($0, / REFERENCES [^ (]+/)) target[table, keys[table]] = substr($0, RSTART + 12, RLENGTH - 12)
    next
}
/^ALTER TABLE [^ ]+ ALTER COLUMN [^ ]+ ADD GENERATED .*\($/ {
    table = $3; column = $6; made = substr($0, index($0, "GENERATED"))
    while ((more = getline) > 0 && $0 != ");") made = made " " $0
    if (more <= 0) exit 1
    lines = split(columns[table], line, "\n"); body = ""; found = 0
    for (i = 1; i <= lines; i++) {
        if (index(line[i], "    " column " ") == 1) {
            found++
            comma = sub(/,$/, "", line[i]) ? "," : ""
            line[i] = line[i] " " made ")" comma
        }
        body = body (i == 1 ? "" : "\n") line[i]
    }
    if (found != 1) exit 1
    columns[table] = body
    next
}
/^CREATE (UNIQUE )?INDEX [^ ]+ ON [^ ]+ .*;$/ {
    table = $2 == "UNIQUE" ? $6 : $5
    if (!(table in columns)) exit 1
    index_of[table] = index_of[table] $0 "\n"
    next
}
{ if (tables) after = after $0 "\n"; else print }
END {
    for (i = 1; i <= tables; i++) if (!(order[i] in state)) emit(order[i])
    printf "%s%s", later, after
}
