#!/usr/bin/env python3
"""Public-only reference corpus from apt-authenticated official package candidates."""
import collections,hashlib,json,os,pathlib,pwd,re,shutil,subprocess,tempfile
from deb_payload import read_deb
PACKAGES=('git','coreutils','file','tar','binutils','binutils-x86-64-linux-gnu','gcc','zstd','bash','findutils','grep','sed','diffutils','util-linux','bsdutils','procps','iproute2','openssl','curl','wget','gzip','xz-utils','bzip2','unzip','zip','patch','make','gawk','mawk','dash','less','libc-bin','debianutils','ncurses-bin','passwd','login','hostname','iputils-ping','e2fsprogs')
ROOTS=('usr/bin/','bin/','usr/sbin/','sbin/')
APT=['apt-get','-o','Acquire::AllowInsecureRepositories=false','-o','Acquire::AllowDowngradeToInsecureRepositories=false','-o','APT::Get::AllowUnauthenticated=false']
def cmd(args,cwd=None):
    return subprocess.run(args,cwd=cwd,check=True,capture_output=True,text=True,timeout=90).stdout
def sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def control(text):
    rows=[]
    for p in text.split('\n\n'):
        row={}
        for line in p.splitlines():
            if line and not line.startswith((' ','\t')) and ':' in line:
                k,v=line.split(':',1);row[k]=v.strip()
        if row:rows.append(row)
    return rows
def collect(name,out):
    pol=cmd(['apt-cache','policy',name]);m=re.search(r'^\s*Candidate:\s*(\S+)',pol,re.M)
    if not m or m.group(1)=='(none)':return {'name':name,'status':'NO_CANDIDATE','apt_policy':pol}
    version=m.group(1)
    rows=[r for r in control(cmd(['apt-cache','show',name+'='+version])) if r.get('Package')==name and r.get('Version')==version and r.get('Architecture') in ('amd64','all') and re.fullmatch('[a-f0-9]{64}',r.get('SHA256','')) and re.fullmatch(r'pool/[A-Za-z0-9.+~:_/%-]+\.deb',r.get('Filename','')) and '..' not in pathlib.PurePosixPath(r['Filename']).parts]
    keys={(r['SHA256'],r['Architecture'],r['Filename'],r.get('Source',name)) for r in rows}
    if len(keys)!=1:return {'name':name,'version':version,'status':'HOLD_AMBIGUOUS_INDEX','apt_policy':pol}
    digest,arch,filename,source=next(iter(keys))
    with tempfile.TemporaryDirectory() as d:
        # APT can download as its dedicated _apt account; prevent root unsandboxed fallback.
        if os.geteuid()==0:
            apt_user=pwd.getpwnam('_apt');os.chown(d,apt_user.pw_uid,apt_user.pw_gid)
        cmd(APT+['download',name+'='+version],d)
        debs=list(pathlib.Path(d).glob('*.deb'))
        if len(debs)!=1:raise ValueError('expected one package archive')
        f=debs[0]
        if (cmd(['dpkg-deb','-f',str(f),'Package']).strip(),cmd(['dpkg-deb','-f',str(f),'Version']).strip(),cmd(['dpkg-deb','-f',str(f),'Architecture']).strip())!=(name,version,arch):raise ValueError('archive identity mismatch')
        ref=read_deb(f,digest,ROOTS)
    o={'name':name,'version':version,'architecture':arch,'source_package_field':source,'filename':filename,'archive_sha256':digest,'status':'APT_INDEX_AND_PAYLOAD_SHA256_MATCH','apt_policy':pol,'reference_payload':ref}
    (out/(name+'.json')).write_text(json.dumps(o,indent=2,sort_keys=True)+'\n')
    return o
def main():
    out=pathlib.Path('reference-output');out.mkdir(exist_ok=False)
    (out/'os-release.txt').write_text(pathlib.Path('/etc/os-release').read_text())
    # Fail closed if not invoked through bootstrap's explicitly isolated APT configuration.
    cfg=pathlib.Path(os.environ.get('APT_CONFIG',''))
    receipt=pathlib.Path('/tmp/public-reference-bootstrap')
    if cfg!=pathlib.Path('/tmp/public-reference-apt.conf') or not cfg.is_file() or not (receipt/'apt-update-success.txt').is_file():
        raise SystemExit('Missing isolated official APT bootstrap receipt')
    if cmd(['dpkg','--print-architecture']).strip()!='amd64':raise SystemExit('Expected amd64 distribution')
    shutil.copytree(receipt,out/'bootstrap-evidence')
    os_release=(out/'os-release.txt').read_text()
    compiler='gcc-13-x86-64-linux-gnu' if re.search(r'^ID=ubuntu$',os_release,re.M) else 'gcc-14-x86-64-linux-gnu' if re.search(r'^ID=debian$',os_release,re.M) else None
    if compiler is None:raise SystemExit('Unsupported distro for compiler reference')
    packages=PACKAGES+(compiler,)
    rows=[];count=0
    with (out/'public-sha256.tsv').open('w') as t:
        for name in packages:
            try:r=collect(name,out)
            except Exception as e:
                r={'name':name,'status':'ERROR','type':type(e).__name__,'message':str(e)[:500]}
                if isinstance(e,subprocess.CalledProcessError):r['stderr']=(e.stderr or '')[-1000:]
            rows.append({k:v for k,v in r.items() if k!='reference_payload'})
            for path,f in r.get('reference_payload',{}).get('files',{}).items():
                if f['kind']=='regular':
                    t.write(f"{f['sha256']}\t{name}:{r['version']}:{path}\n");count+=1
    statuses=collections.Counter(r['status'] for r in rows)
    success=statuses['APT_INDEX_AND_PAYLOAD_SHA256_MATCH']
    status='COMPLETE' if count and success==len(packages) else 'PARTIAL' if count else 'NO_REFERENCES'
    summary={'status':status,'packages':rows,'reference_regular_paths':count,'counts_by_status':dict(statuses),'scope':'generic public packages only; archive expected digest obtained from isolated official APT index after authenticated apt update; no private target input; source lineage not inferred'}
    (out/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'status':status,'packages':[(r['name'],r['status']) for r in rows],'reference_regular_paths':count},indent=2))
    # Partial cannot be inferred as a complete corpus; upload artifacts in an always() step.
    if status!='COMPLETE':raise SystemExit(2 if count else 1)
if __name__=='__main__':main()
