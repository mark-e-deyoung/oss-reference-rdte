#!/usr/bin/env python3
"""Offline, bounded known-file hash search. No network; no binary execution."""
import argparse, collections, contextlib, json, pathlib, re, sqlite3
HEX = re.compile(r'^[a-fA-F0-9]{64}$')
BLOCK = 128

def collect_subjects(rows):
    by=collections.defaultdict(list); unhashable=[]
    for r in rows:
        path=r.get('path') or r.get('name')
        kind=r.get('kind','regular')
        digest=r.get('resolved_sha256') if kind=='symlink' else r.get('sha256')
        if not isinstance(path,str) or not path or not isinstance(digest,str) or not HEX.fullmatch(digest):
            unhashable.append({'path':path,'kind':kind,'reason':'NO_VALID_CONTENT_DIGEST'})
            continue
        by[digest.lower()].append({'path':path,'kind':kind,'comparison':'RESOLVED_TARGET_BYTES' if kind=='symlink' else 'FILE_CONTENT_BYTES'})
    return dict(by),unhashable

def tsv_records(f,fmt):
    for line in f:
        p=line.rstrip('\r\n').split('\t',2)
        if fmt=='nsrl' and len(p)==3 and HEX.fullmatch(p[1]):
            yield {'sha256':p[1],'name':p[2],'source':'NSRL_LEGACY_REFERENCE_RECORD'}
        elif fmt=='sha256-tsv' and len(p)>=2 and HEX.fullmatch(p[0]):
            yield {'sha256':p[0],'name':p[1],'source':'CALLER_SUPPLIED_REFERENCE_CATALOG'}

def sqlite_records(path, hashes):
    # RDSv3 documented FILE schema; parameters only, immutable corpus snapshot
    # expected to have been fully materialized and independently verified.
    if not path.is_file(): raise ValueError('missing SQLite corpus')
    uri=path.resolve().as_uri()+'?mode=ro&immutable=1'
    with contextlib.closing(sqlite3.connect(uri,uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA query_only=ON')
        cols={r[1].lower() for r in db.execute('PRAGMA table_info(FILE)')}
        if not {'sha256','file_name','file_size','package_id'}<=cols:
            raise ValueError('unrecognized FILE table/view schema')
        hashes=sorted(hashes)
        for start in range(0,len(hashes),BLOCK):
            batch=hashes[start:start+BLOCK]
            # NIST FILE view documented uppercase; case variants cover lower-case tables.
            params=list(dict.fromkeys([v for h in batch for v in (h,h.upper())]))
            q='SELECT sha256,file_name,file_size,package_id FROM FILE WHERE sha256 IN ('+','.join(['?']*len(params))+')'
            for sha,name,size,pkg in db.execute(q,params):
                yield {'sha256':sha,'name':name,'file_size':size,'package_id':pkg,'source':'NSRL_RDSV3_FILE; AUTHENTICITY_EXTERNAL'}

def intersect(by, records, cap=20):
    counts=collections.Counter(); examples=collections.defaultdict(list); scanned=0
    if not 1<=cap<=1000: raise ValueError('cap outside [1,1000]')
    for record in records:
        scanned+=1
        h=record.get('sha256','')
        if not isinstance(h,str) or not HEX.fullmatch(h):continue
        h=h.lower()
        if h not in by:continue
        counts[h]+=1
        if len(examples[h])<cap:examples[h].append(record)
    matches=[{'sha256':h,'subject_paths':by[h],'reference_count':counts[h],'references':examples[h],'references_truncated':counts[h]>len(examples[h]),'status':'EXACT_REFERENCE_BYTES; REFERENCE_AUTHENTICITY_AND_LINEAGE_SEPARATE'} for h in sorted(counts)]
    return {'distinct_target_digests':len(by),'matched_distinct_digests':len(matches),'unmatched_distinct_digests':len(by)-len(matches),'matched_subject_paths':sum(len(by[h]) for h in counts),'valid_reference_records_examined':scanned,'matches':matches}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('--subject',required=True,type=pathlib.Path)
    a.add_argument('--catalog',required=True,type=pathlib.Path)
    a.add_argument('--format',choices=['nsrl','sha256-tsv','deb-payload','nsrl-sqlite'],required=True)
    a.add_argument('--out',required=True,type=pathlib.Path)
    a.add_argument('--max-references-per-digest',type=int,default=20)
    args=a.parse_args()
    with args.subject.open() as f:s=json.load(f)
    by,unhashed=collect_subjects(s.get('entries',s.get('members',[])))
    if args.format=='nsrl-sqlite':
        result=intersect(by,sqlite_records(args.catalog,by.keys()),args.max_references_per_digest)
    elif args.format=='deb-payload':
        with args.catalog.open() as f:r=json.load(f)
        payload=r.get('reference_payload',r)
        records=(dict(v,name=k,source='CALLER_SUPPLIED_DEB_PAYLOAD; AUTHENTICATED_REFERENCE_RECEIPT_EXTERNAL') for k,v in payload['files'].items())
        result=intersect(by,records,args.max_references_per_digest)
    else:
        with args.catalog.open(encoding='utf-8',errors='replace') as f:result=intersect(by,tsv_records(f,args.format),args.max_references_per_digest)
    result.update(catalog_mode=args.format, reference_scan='INDEXED_MATCH_QUERY' if args.format=='nsrl-sqlite' else 'STREAM_OR_RECORD_SCAN', unhashed_subject_count=len(unhashed),unhashed_subjects=unhashed,scope='offline; no subject digest sent to service; absent match does not imply source modification')
    with args.out.open('x') as f:json.dump(result,f,indent=2,sort_keys=True);f.write('\n')
if __name__=='__main__':main()
