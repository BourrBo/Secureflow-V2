from pathlib import Path
import hashlib,json,sqlite3,sys
from contextlib import closing

action,a,p2=map(str,sys.argv[1:])
a,p2=map(Path,(a,p2))
files = {name:a/("public-"+name+".sqlite") for name in ("v7","v8")}
if action in files:
    from p2.phase05.depsentry import Advisory,index_advisories
    data=json.loads(next(p2.glob("Phase-5*/fixtures/phase5-cleanup/phase5-public-osv.json")).read_text(encoding="utf8"))
    models=[Advisory(id=row["id"], source=f"https://osv.dev/vulnerability/{row['id']}",
                     modified=row["modified"],affected=row["affected"],withdrawn=row.get("withdrawn"))
            for row in data]
    index_advisories(files[action],models)
else:
    def db(path):
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro",uri=True)) as conn:
            names=[x[0] for x in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
            summary={}
            for name in names:
                columns=[x[1] for x in conn.execute(f"PRAGMA table_info({name})")]
                results=conn.execute(f"SELECT * FROM {name}").fetchall()
                summary[name]=(columns,results)
            return summary
    def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
    from collections import Counter
    dbs=[db(p) for p in files.values()]
    hashes=[digest(p) for p in files.values()]
    assert dbs[0].keys()==dbs[1].keys()
    metrics=[json.loads((x/"phase5-corpus-metrics.json").read_text()) for x in
             (a.parent/".secureflow-eighth-verification/public",a/"public")]
    assert [m["snapshot_sha256"] for m in metrics]==hashes
    tables={}
    for table,(cols,before) in dbs[0].items():
        cols2,after=dbs[1][table]
        assert cols==cols2
        old,new=Counter(before)-Counter(after),Counter(after)-Counter(before)
        fields=[i for i,col in enumerate(cols) if col in {"modified","withdrawn"}]
        def key(row):
            return tuple(x for i,x in enumerate(row) if i not in fields)
        assert Counter([key(x) for x in before])==Counter([key(x) for x in after])
        assert sum(old.values())==sum(new.values())
        matched={key(row):row for row in new}
        examples=[]
        for row in old:
            other=matched[key(row)]
            diff={cols[j]:[row[j],other[j]] for j in fields if row[j]!=other[j]}
            if len(examples)<4: examples.append({"key":key(row),"changed":diff})
        tables[table]={"rows":len(before),"rows_with_changed_timestamp":sum(old.values()),"sample":examples}
    print(json.dumps({"v7_snapshot":hashes[0],"v8_snapshot":hashes[1],
                     "non_timestamp_rows_equal":True,"tables":tables},indent=2))

