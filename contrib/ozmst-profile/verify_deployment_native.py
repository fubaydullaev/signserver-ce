import base64,json,re,sys
from pathlib import Path
work=Path(sys.argv[1]);source=Path(sys.argv[2]);sys.path.insert(0,str(source))
from pki_explicit import certificate_fields,signer_point,verify_components,matches_algorithm,verify
from profile_evidence import children,single,oid,algorithm
from candidate_pki_search import native_digest
from reference_compare import table_bytes
manifest=json.loads((source/"multi-specimens.json").read_text())
profile=list(manifest["profiles"].values())[0]
generated=len(sys.argv)>4 and sys.argv[4]=="generated"
prefix="ozmst-generated" if generated else "ozmst-explicit"
def pem(path):
    value=re.search(r"-----BEGIN [^-]+-----(.*?)-----END [^-]+-----",path.read_text(),re.S)
    assert value is not None
    return base64.b64decode(value.group(1))
leaf=pem(work/"ozmst-generated-issued.pem") if generated else bytes.fromhex((source/"pkix.vec").read_text().splitlines()[0].split("|")[2])
certificate=certificate_fields(leaf)
public=signer_point(certificate["spki"],profile)
digest=native_digest(Path(sys.argv[3]),True)
message=(work/(prefix+"-message.txt")).read_bytes()
raw=(work/(prefix+".sig")).read_bytes()
def check_signature(payload,signature):
    assert len(signature)==64
    s,r=(int.from_bytes(signature[i:i+32],"big") for i in (0,32))
    return verify_components(payload,public,r,s,profile,digest)
if generated:
    assert verify(pem(work/"ozmst-generated.csr"),"csr",profile,digest)
assert check_signature(message,raw)
assert not check_signature(message+b"changed",raw)
outer=children(single((work/(prefix+"-der.cms")).read_bytes()))
assert oid(outer[0])=="1.2.840.113549.1.7.2"
fields=children(children(outer[1],160)[0])
content=children(fields[2])
assert oid(content[0])=="1.2.840.113549.1.7.1"
assert children(content[1],160)[0][1]==message
infos=children(fields[-1],49);assert len(infos)==1
info=children(infos[0]);sid=children(info[1])
assert sid[0][2]==certificate["issuer"] and sid[1][2]==certificate["serial"]
matches_algorithm(algorithm(info[2]),profile["pki"]["digest"])
matches_algorithm(algorithm(info[-2]),profile["pki"]["signature"])
attrs=children(info[3],160);assert len(attrs)==len({oid(children(a)[0]) for a in attrs})
assert [a[2] for a in attrs]==sorted(a[2] for a in attrs)
values={oid(children(a)[0]):children(children(a)[1],49)[0] for a in attrs}
assert oid(values["1.2.840.113549.1.9.3"])=="1.2.840.113549.1.7.1"
assert values["1.2.840.113549.1.9.4"][1]==digest(message,table_bytes(profile["hash"]))
if "1.2.840.113549.1.9.52" in values:
    protected=children(values["1.2.840.113549.1.9.52"])
    assert protected[0][2]==info[2][2]
    assert bytes([48])+protected[1][2][1:]==info[-2][2]
signed=bytes([49])+info[3][2][1:]
assert check_signature(signed,info[-1][1])
assert not check_signature(signed+b"changed",info[-1][1])
print("Independent native digest and Python EC arithmetic verified deployed raw and CMS signatures, rejected both tampered payloads")