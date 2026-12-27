#!/usr/bin/env python3
"""Public vendor archive checksums/full ordinary package payload index. Never install vendor code."""
import json,os,pathlib,pwd,re,subprocess,tempfile
from deb_payload import read_deb

def cmd(args,cwd=None):
 return subprocess.run(args,cwd=cwd,check=True,capture_output=True,text=True,timeout=120).stdout

def fields(text):
 return [dict(line.split(': ',1) for line in stanza.splitlines() if ': ' in line and not line.startswith((' ','\t'))) for stanza in text.strip().split('\n\n')]

def main():
 if os.environ.get('APT_CONFIG')!='/tmp/vendor-reference.conf' or not pathlib.Path('/tmp/vendor-reference-evidence/index-ok.txt').is_file():raise SystemExit('Missing authenticated index receipt')
 if cmd(['dpkg','--print-architecture']).strip()!='amd64':raise SystemExit('Unexpected architecture')
 out=pathlib.Path('vendor-output');out.mkdir(exist_ok=False)
 listing=cmd(['apt-cache','madison','tailscale']);(out/'madison.txt').write_text(listing)
 versions=list(dict.fromkeys(l.split('|')[1].strip() for l in listing.splitlines() if l.count('|')>=2))[:6]
 if not versions:raise SystemExit('No vendor package candidates')
 rows=[];count=0
 with (out/'public-sha256.tsv').open('w') as t:
  for v in versions:
   try:
    if not re.fullmatch(r'[A-Za-z0-9.+:~_-]+',v):raise ValueError('invalid version')
    found=[x for x in fields(cmd(['apt-cache','show','tailscale='+v])) if x.get('Package')=='tailscale' and x.get('Version')==v and x.get('Architecture')=='amd64' and re.fullmatch('[a-f0-9]{64}',x.get('SHA256',''))]
    digests={x['SHA256'] for x in found}
    if len(digests)!=1:raise ValueError('ambiguous index')
    digest=next(iter(digests))
    with tempfile.TemporaryDirectory() as d:
     if os.geteuid()==0:
      a=pwd.getpwnam('_apt');os.chown(d,a.pw_uid,a.pw_gid)
     cmd(['apt-get','download','tailscale='+v],d)
     files=list(pathlib.Path(d).glob('*.deb'))
     if len(files)!=1:raise ValueError('archive count')
     p=files[0]
     if [cmd(['dpkg-deb','-f',str(p),k]).strip() for k in ['Package','Version','Architecture']]!=['tailscale',v,'amd64']:raise ValueError('archive identity')
     payload=read_deb(p,digest,('',))
    for path,entry in payload['files'].items():
     if entry['kind']=='regular':t.write(f"{entry['sha256']}\ttailscale:{v}:{path}\n");count+=1
    rows.append({'version':v,'status':'INDEX_AND_ARCHIVE_SHA256_MATCH','archive_sha256':digest,'payload':payload})
   except Exception as e:rows.append({'version':v,'status':'ERROR','type':type(e).__name__,'message':str(e)[:500]})
 status='COMPLETE' if count and all(r['status']=='INDEX_AND_ARCHIVE_SHA256_MATCH' for r in rows) else 'PARTIAL' if count else 'NO_REFERENCES'
 (out/'summary.json').write_text(json.dumps({'status':status,'versions':rows,'reference_regular_paths_all_payload':count,'trust':'Vendor key retrieved by HTTPS from official vendor URL; APT signed index validated against that key, fingerprint recorded; independent out-of-band root verification not performed. No subject inputs or target execution.'},indent=2,sort_keys=True)+'\n')
 print(status,count)
 if status!='COMPLETE':raise SystemExit(2)
if __name__=='__main__':main()
