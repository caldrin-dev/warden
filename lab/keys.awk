/^CREATE TABLE [^ ]+ \($/ { t = $3 }
/^ALTER TABLE ONLY [^ ]+$/ { a = $4; h = $0; getline; if (/FOREIGN KEY/) { fk = fk h "\n" $0 "\n" } else { sub(/^    ADD /, "    "); sub(/;$/, ""); k[a] = k[a] ",\n" $0 } next }
{ l[++n] = $0; if ($0 == ");" && t != "") { at[n] = t; t = "" } }
END { for (i = 1; i <= n; i++) { if (i + 1 in at) printf "%s%s\n", l[i], k[at[i + 1]]; else print l[i] } printf "%s", fk }
