"""Rebase a P2-approved candidate without writing to the delivered application."""
import difflib
import re
import sys
from pathlib import Path

root, isolated, old_patch, new_patch = map(Path, sys.argv[1:])
targets={"backend/routes/container.py","backend/integrations/app.py"}
historical=old_patch.read_text(encoding="utf-8")
doc=historical.splitlines(keepends=True)
result=[]
files={}
for i,line in enumerate(doc):
    if line.startswith("--- "):
        target=line[4:].strip()
        assert target in targets and target not in files
        contents=(root/target).read_text(encoding="utf-8").splitlines(keepends=True)
        files[target]=(contents, [])
    if not line.startswith("@@ "):
        continue
    current=[]
    for row in doc[i+1:]:
        if row.startswith(("@@ ","--- ","+++ ")):
            break
        if row[0] not in " +-":
            break
        current.append(row)
    before=[row[1:] for row in current if row[0] in " -"]
    after=[row[1:] for row in current if row[0] in " +"]
    contents, hunks=files[target]
    hits=[i for i in range(len(contents)+1-len(before)) if contents[i:i+len(before)]==before]
    if not hits and target=="backend/integrations/app.py":
        before=[row.replace("them \ufffd this","them — this") for row in before]
        after=[row.replace("them \ufffd this","them — this") for row in after]
        hits=[i for i in range(len(contents)+1-len(before)) if contents[i:i+len(before)]==before]
    assert len(hits)==1,(target,line)
    assert not hunks or hits[0]>=hunks[-1][0]+len(hunks[-1][1])
    hunks.append((hits[0],before,after))
for target,(original,hunks) in files.items():
    patched=original.copy()
    for idx,before,after in reversed(hunks):
        assert patched[idx:idx+len(before)]==before
        patched[idx:idx+len(before)]=after
    path=isolated/target
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text("".join(patched),encoding="utf-8",newline="\n")
    compile(path.read_bytes(), str(path), "exec")
    result.extend(difflib.unified_diff(original,patched,target,target))
    print(target,len(hunks),"historical hunks reproduced in isolated copy")
assert set(files)==targets
new_patch.write_text("".join(result),encoding="utf-8",newline="\n")
