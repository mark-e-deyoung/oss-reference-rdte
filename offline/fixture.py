#!/usr/bin/env python3
"""Original C fixture builds and 1M-row offline hash lookup; binaries never executed."""
import hashlib,json,pathlib,resource,shutil,sqlite3,subprocess,sys,time,tempfile
from hash_intersection_v2 import collect_subjects,intersect,sqlite_records,tsv_records
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024**2),b''): h.update(b)
 return h.hexdigest()
def main(out):
 out.mkdir(parents=True,exist_ok=False)
 src=out/'source.c'; src.write_text('int main(void){return 7;}\n')
 altered=out/'altered.c'; altered.write_text('int main(void){return 8;}\n')
 public=out/'reference.bin'; variant=out/'changed.bin'
 for s,p in [(src,public),(altered,variant)]:
  subprocess.run(['/usr/bin/cc','-O2','-o',str(p),str(s)],check=True,capture_output=True)
 known=sha(public);other=sha(variant)
 assert known!=other
 alias=out/'renamed.bin';shutil.copyfile(public,alias)
 link=out/'link.bin';link.symlink_to(alias.name)
 unresolved=out/'missing-link.bin';unresolved.symlink_to('absent')
 subjects={'entries':[{'name':alias.name,'kind':'regular','sha256':sha(alias)},{'name':link.name,'kind':'symlink','resolved_sha256':sha(link.resolve(strict=True))},{'name':variant.name,'kind':'regular','sha256':other},{'name':unresolved.name,'kind':'symlink','target':'absent'}]}
 by,unhashed=collect_subjects(subjects['entries'])
 corpus=out/'synthetic-reference-1m.tsv'
 rows=1000000;cap=7
 with corpus.open('w') as f:
  for i in range(rows):
   digest=known.upper() if i%10000==0 else hashlib.sha256(('fixture-row:'+str(i)).encode()).hexdigest()
   f.write(digest+'\tsynthetic-public-reference-'+str(i)+'\n')
 before=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
 start=time.monotonic()
 with corpus.open() as f:r=intersect(by,tsv_records(f,'sha256-tsv'),cap)
 elapsed=round(time.monotonic()-start,3);peak=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
 assert r['valid_reference_records_examined']==rows
 assert r['matched_distinct_digests']==1 and r['matched_subject_paths']==2
 assert r['matches'][0]['reference_count']==100 and len(r['matches'][0]['references'])==cap
 assert r['unmatched_distinct_digests']==1 and len(unhashed)==1
 db=out/'rds-v3-fixture.sqlite'
 with sqlite3.connect(db) as c:
  c.execute('CREATE TABLE FILE(sha256 VARCHAR NOT NULL,sha1 VARCHAR NOT NULL,md5 VARCHAR NOT NULL,crc32 VARCHAR NOT NULL,file_name VARCHAR NOT NULL,file_size INTEGER NOT NULL,package_id INTEGER NOT NULL,PRIMARY KEY(sha256,sha1,md5,file_name,file_size,package_id))')
  c.execute('INSERT INTO FILE VALUES(?,?,?,?,?,?,?)',(known.upper(),'0'*40,'0'*32,'0'*8,'different-public-name',public.stat().st_size,1))
 d_before=sha(db);sr=intersect(by,sqlite_records(db,by));assert sha(db)==d_before
 assert sr['matched_distinct_digests']==1 and sr['matched_subject_paths']==2
 receipt={'status':'PASS_SYNTHETIC_OFFLINE_ONLY','compiler':subprocess.run(['/usr/bin/cc','--version'],capture_output=True,text=True,check=True).stdout.splitlines()[0],'target_binaries_executed':False,'public_reference_corpus_acquired':False,'private_actor_digest_queried_external':False,'tsv_rows':rows,'tsv_bytes':corpus.stat().st_size,'tsv_sha256':sha(corpus),'tsv_scan_seconds':elapsed,'peak_rss_kib_before':before,'peak_rss_kib_after':peak,'tsv_result':r,'sqlite_result':sr,'sqlite_sha256_unchanged':d_before,'unhashed':unhashed,'subjects':subjects}
 (out/'fixture-receipt.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
 print(json.dumps({k:v for k,v in receipt.items() if k not in ('tsv_result','sqlite_result','unhashed','subjects')},indent=2))
if __name__=='__main__':main(pathlib.Path(sys.argv[1]).absolute())
