import hashlib,io,pathlib,sqlite3,tempfile,unittest
from hash_intersection_v2 import collect_subjects,intersect,sqlite_records,tsv_records
class T(unittest.TestCase):
 def test_alias_semantics(self):
  h='a'*64
  by,missing=collect_subjects([{'name':'renamed','kind':'regular','sha256':h},{'name':'link','kind':'symlink','resolved_sha256':h},{'name':'unresolved','kind':'symlink','target':'renamed','sha256':h}])
  self.assertEqual(len(missing),1)
  r=intersect(by,[{'sha256':h,'name':'different-upstream-name'}])
  self.assertEqual(r['matched_distinct_digests'],1)
  self.assertEqual(r['matched_subject_paths'],2)
  self.assertEqual(r['matches'][0]['subject_paths'][1]['comparison'],'RESOLVED_TARGET_BYTES')
 def test_unmatched_no_lineage(self):
  by,_=collect_subjects([{'name':'A','sha256':'a'*64}])
  r=intersect(by,[{'name':'B','sha256':'b'*64}])
  self.assertEqual(r['unmatched_distinct_digests'],1)
  self.assertFalse(r['matches'])
 def test_reference_cap(self):
  h='a'*64;by,_=collect_subjects([{'name':'A','sha256':h}])
  r=intersect(by,({'sha256':h,'name':str(i)} for i in range(1000)),cap=3)
  m=r['matches'][0]
  self.assertEqual(m['reference_count'],1000)
  self.assertEqual(len(m['references']),3)
  self.assertTrue(m['references_truncated'])
 def test_uppercase_nsrl_tsv(self):
  h='A'*64
  self.assertEqual(list(tsv_records(io.StringIO('b'*40+'\t'+h+'\tname\n'),'nsrl'))[0]['sha256'],h)
 def test_rds_v3_sqlite(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)/'n.db'
   with sqlite3.connect(p) as c:
    c.execute('CREATE TABLE FILE(sha256 TEXT, file_name TEXT,file_size INTEGER,package_id INTEGER)')
    c.execute('INSERT INTO FILE VALUES(?,?,?,?)',('A'*64,'ref',1,5))
    c.execute('INSERT INTO FILE VALUES(?,?,?,?)',('b'*64,'ref2',2,6))
    c.execute('INSERT INTO FILE VALUES(?,?,?,?)',('C'*64,'excluded',3,6))
   by,_=collect_subjects([{'name':'a','sha256':'a'*64},{'name':'b','sha256':'B'*64}])
   before=hashlib.sha256(p.read_bytes()).digest()
   r=intersect(by,sqlite_records(p,by))
   self.assertEqual(r['matched_distinct_digests'],2)
   self.assertEqual(before,hashlib.sha256(p.read_bytes()).digest())
 def test_sqlite_schema_failclosed(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)/'n.db'
   with sqlite3.connect(p) as c:c.execute('CREATE TABLE FILE(sha1 TEXT)')
   with self.assertRaises(ValueError):list(sqlite_records(p,['a'*64]))
 def test_no_digest_symlink(self):
  by,missing=collect_subjects([{'kind':'symlink','name':'s','target':'x'}])
  self.assertFalse(by); self.assertEqual(len(missing),1)
