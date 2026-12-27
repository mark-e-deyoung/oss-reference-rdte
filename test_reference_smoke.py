import hashlib,io,pathlib,subprocess,tarfile,tempfile,unittest
from unittest.mock import patch
from reference_smoke import collect,control,ROOTS
from deb_payload import scan,read_deb

class TestReference(unittest.TestCase):
 def test_control(self):
  rows=control('Package: git\nVersion: 1.0\nSHA256: '+ 'a'*64+'\n long\n\nPackage: file\nVersion: 2\n')
  self.assertEqual(len(rows),2);self.assertEqual(rows[0]['SHA256'],'a'*64)
 def test_no_candidate(self):
  with tempfile.TemporaryDirectory() as d,patch('reference_smoke.cmd',return_value='  Candidate: (none)\n'):
   self.assertEqual(collect('demo',pathlib.Path(d))['status'],'NO_CANDIDATE')
 def test_index_conflict(self):
  with tempfile.TemporaryDirectory() as d,patch('reference_smoke.cmd',side_effect=['  Candidate: 1\n','Package: demo\nVersion: 1\nArchitecture: amd64\nFilename: pool/main/d/demo/demo_1_amd64.deb\nSHA256: '+'a'*64+'\n\nPackage: demo\nVersion: 1\nArchitecture: amd64\nFilename: pool/main/d/demo/demo_1_amd64.deb\nSHA256: '+'b'*64+'\n']):
   self.assertEqual(collect('demo',pathlib.Path(d))['status'],'HOLD_AMBIGUOUS_INDEX')
 def test_legacy_and_hardlinks(self):
  data=io.BytesIO()
  with tarfile.open(fileobj=data,mode='w') as t:
   for name,content in [('bin/demo',b'one'),('usr/sbin/other',b'two'),('usr/share/ignored',b'x')]:
    m=tarfile.TarInfo(name);m.size=len(content);t.addfile(m,io.BytesIO(content))
   m=tarfile.TarInfo('usr/bin/alias');m.type=tarfile.LNKTYPE;m.linkname='bin/demo';t.addfile(m)
  data.seek(0)
  with tarfile.open(fileobj=data) as t:o=scan(t,ROOTS)
  self.assertEqual(o['usr/bin/alias']['sha256'],o['bin/demo']['sha256']); self.assertEqual(o['usr/sbin/other']['size'],3); self.assertNotIn('usr/share/ignored',o)
 def test_traversal(self):
  data=io.BytesIO()
  with tarfile.open(fileobj=data,mode='w') as t:
   m=tarfile.TarInfo('../evil');m.size=1;t.addfile(m,io.BytesIO(b'x'))
  data.seek(0)
  with tarfile.open(fileobj=data) as t:
   with self.assertRaises(ValueError):scan(t,ROOTS)
 def test_real_deb_and_mocked_apt_round_trip(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=pathlib.Path(tmp);pkg=root/'pkg';(pkg/'DEBIAN').mkdir(parents=True);(pkg/'bin').mkdir();(pkg/'bin/demo').write_bytes(b'benign fixture')
   (pkg/'DEBIAN/control').write_text('Package: demo\nVersion: 1.0\nArchitecture: all\nMaintainer: Test <test@example.invalid>\nDescription: benign fixture\n')
   incoming=root/'fixture.deb';subprocess.run(['/usr/bin/dpkg-deb','--build','--root-owner-group',str(pkg),str(incoming)],check=True,capture_output=True)
   checksum=hashlib.sha256(incoming.read_bytes()).hexdigest()
   observed=read_deb(incoming,checksum,ROOTS);self.assertEqual(observed['files']['bin/demo']['size'],14)
   def mock(args,cwd=None):
    if args[:2]==['apt-cache','policy']:return '  Candidate: 1.0\n'
    if args[:2]==['apt-cache','show']:return 'Package: demo\nVersion: 1.0\nArchitecture: all\nFilename: pool/main/d/demo/demo_1.0_all.deb\nSHA256: '+checksum+'\n'
    if args[0]=='apt-get':(pathlib.Path(cwd)/'fixture.deb').write_bytes(incoming.read_bytes());return ''
    return subprocess.run(args,check=True,capture_output=True,text=True).stdout
   with patch('reference_smoke.cmd',side_effect=mock):r=collect('demo',root)
   self.assertEqual(r['status'],'APT_INDEX_AND_PAYLOAD_SHA256_MATCH'); self.assertEqual(r['reference_payload']['files']['bin/demo']['sha256'],hashlib.sha256(b'benign fixture').hexdigest());self.assertTrue((root/'demo.json').exists())
if __name__=='__main__':unittest.main()
