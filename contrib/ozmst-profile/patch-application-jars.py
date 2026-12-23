import zipfile,sys
from pathlib import Path
work=Path(sys.argv[1])
dest=work/"app-patches"
def patch(source,target,classes):
    replacements={name: data for name,data in classes}
    with zipfile.ZipFile(source) as old,zipfile.ZipFile(target,"w",zipfile.ZIP_DEFLATED) as new:
        for entry in old.infolist():
            if entry.filename not in replacements:
                new.writestr(entry,old.read(entry))
        for name,data in replacements.items():
            new.writestr(name,data)
    print(target.name,len(replacements),"patched classes")
def classes(root,predicate):
    return [(p.relative_to(root).as_posix(),p.read_bytes()) for p in root.rglob("*.class") if predicate(p)]
e=dest/"ejbca"
patch(work/"app-stock/ejbca-compile/lib/cesecore-common.jar",dest/"cesecore-common.jar",classes(e,lambda p:p.name.startswith("CertificateProfile")))
patch(work/"app-stock/ejbca-compile/lib/cesecore-x509ca.jar",dest/"cesecore-x509ca.jar",classes(e,lambda p:p.name.startswith("X509CAImpl")))
patch(work/"app-stock/signserver-compile/lib/SignServer-Server-7.7.1.jar",dest/"SignServer-Server-7.7.1.jar",classes(dest/"signserver",lambda p:True))