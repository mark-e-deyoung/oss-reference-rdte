#!/usr/bin/env python3
"""One-shot, offline comparison against committed public reference catalogs."""
import argparse,json,pathlib
from hash_intersection_v2 import collect_subjects,intersect,tsv_records
ROOT=pathlib.Path(__file__).resolve().parents[1]
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--subject',required=True,type=pathlib.Path)
    p.add_argument('--out',required=True,type=pathlib.Path)
    a=p.parse_args(); subject=a.subject.resolve(); output=a.out.resolve()
    if subject.is_relative_to(ROOT) or output.is_relative_to(ROOT):
        p.error('Private subject and results must be outside the repository')
    if output.exists():p.error('Refusing to overwrite an existing report')
    with subject.open() as f:s=json.load(f)
    rows=s.get('entries',s.get('members',[]))
    if not isinstance(rows,list) or not rows:p.error('No subject entries')
    by,unhashed=collect_subjects(rows)
    if not by:p.error('No valid subject content digests')
    catalogs=sorted((ROOT/'corpora').glob('run-*/*/public-sha256.tsv'))
    if not catalogs:p.error('No committed reference catalogs found')
    summaries=[]; union=set()
    for catalog in catalogs:
        with catalog.open(encoding='utf-8') as f:r=intersect(by,tsv_records(f,'sha256-tsv'))
        union.update(m['sha256'] for m in r['matches'])
        summaries.append({'catalog':str(catalog.relative_to(ROOT)),**r})
    report={'scope':'Offline exact byte matches; unmatched does not imply modification','distinct_target_digests':len(by),'matched_distinct_digests':len(union),'unclassified_distinct_digests':len(by)-len(union),'unhashed_subject_count':len(unhashed),'catalogs':summaries}
    with output.open('x') as f:json.dump(report,f,indent=2,sort_keys=True);f.write('\n')
    print(json.dumps({k:v for k,v in report.items() if k!='catalogs'}))
if __name__=='__main__':main()
