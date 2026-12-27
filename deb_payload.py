#!/usr/bin/env python3
"""Read ordinary Debian package bytes without installation/extraction.
Checksum input must be verified via signed archive metadata for trusted comparison.
"""
import argparse,hashlib,json,pathlib,re,subprocess,tarfile
MIB=1024*1024
DIGEST=re.compile(r'^[a-f0-9]{64}$')
def hash_file(f):
    h=hashlib.sha256()
    for b in iter(lambda:f.read(MIB),b''): h.update(b)
    return h.hexdigest()
def norm(name):
    p=pathlib.PurePosixPath(name)
    if p.is_absolute() or '..' in p.parts or '\x00' in name: raise ValueError('unsafe package member')
    return str(p)
def scan(t,roots=('usr/bin/',)):
    entries={}; hard={}; seen=set(); total=0
    for m in t:
        n=norm(m.name)
        if n in seen: raise ValueError('duplicate package member')
        seen.add(n)
        if len(seen)>150000: raise ValueError('member count bound')
        total+=m.size
        if total>8*1024**3: raise ValueError('expanded size bound')
        if not n.startswith(roots): continue
        if m.isdir(): continue
        if m.isfile():
            f=t.extractfile(m)
            if f is None: raise ValueError('member unreadable')
            entries[n]={'kind':'regular','sha256':hash_file(f),'size':m.size}
        elif m.issym(): entries[n]={'kind':'symlink','target':m.linkname}
        elif m.islnk(): hard[n]=norm(m.linkname)
        else: raise ValueError('unexpected executable member type')
    # Resolve only links entirely within the eligible corpus, not OS filesystem.
    for n,target in hard.items():
        seen_targets={n}
        while target in hard:
            if target in seen_targets: raise ValueError('hardlink cycle')
            seen_targets.add(target);target=hard[target]
        if target in entries and entries[target]['kind']=='regular':
            entries[n]=dict(entries[target],hardlink_target=target)
        else: entries[n]={'kind':'unknown_hardlink','target':target}
    return entries
def read_deb(path,expected,roots=('usr/bin/',)):
    if not DIGEST.fullmatch(expected): raise ValueError('invalid expected SHA256')
    with open(path,'rb') as f: got=hash_file(f)
    if got!=expected: raise ValueError('package checksum mismatch')
    p=subprocess.Popen(['/usr/bin/dpkg-deb','--fsys-tarfile',str(path)],stdout=subprocess.PIPE)
    try:
        with tarfile.open(fileobj=p.stdout,mode='r|') as t: entries=scan(t,roots)
        for _ in iter(lambda:p.stdout.read(MIB),b''): pass
        if p.wait()!=0: raise ValueError('dpkg-deb failed')
    except BaseException:
        p.kill();p.wait();raise
    finally:
        p.stdout.close()
    return {'archive_sha256':got,'trust':'CHECKSUM_MATCH_ONLY; signed metadata verification external prerequisite','files':entries}
def compare(reference,subject):
    out=[]
    for n,r in sorted(reference['files'].items()):
        path=n.removeprefix('usr/bin/')
        s=subject.get(path)
        if s is None:status='SUBJECT_MISSING'
        elif r['kind']=='regular' and s['kind']=='regular':
            status='EXACT_REFERENCE_BYTES' if r['sha256']==s.get('sha256') else 'HASH_MISMATCH_ORIGIN_UNKNOWN'
        elif r['kind']=='symlink' and s['kind']=='symlink':
            status='SAME_SYMLINK_TARGET' if r['target']==s.get('target') else 'LINK_TARGET_DIFFERS'
        else:status='TYPE_DIFFERS_OR_UNRESOLVED'
        out.append({'path':n,'status':status})
    return out
def main():
    a=argparse.ArgumentParser();a.add_argument('archive',type=pathlib.Path);a.add_argument('expected_sha256');a.add_argument('--subject',type=pathlib.Path);a.add_argument('--out',required=True,type=pathlib.Path);args=a.parse_args()
    o=read_deb(args.archive,args.expected_sha256)
    if args.subject:
        with args.subject.open() as f:s=json.load(f)
        o['comparison']=compare(o,{r['name']:r for r in s['entries']})
    with args.out.open('x') as f:json.dump(o,f,indent=2,sort_keys=True);f.write('\n')
if __name__=='__main__':main()
