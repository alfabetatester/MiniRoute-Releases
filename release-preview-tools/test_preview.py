"""Synthetic local tests only; no API, no real signing or credentials."""
import hashlib, json, os, pathlib, tempfile, unittest, zipfile
from unittest.mock import patch
import preview as p

APK_NAMES=['AndroidManifest.xml','resources.arsc','classes.dex','lib/arm64-v8a/libminiroute_android.so','lib/x86_64/libminiroute_android.so','assets/licenses/OISD-LICENSE.txt','assets/licenses/OISD-NOTICE.md']
class DraftTests(unittest.TestCase):
 def test_payload_equivalence_and_leaks(self):
  with tempfile.TemporaryDirectory() as d:
   a,b=pathlib.Path(d)/'a.apk',pathlib.Path(d)/'b.apk'
   for path,signed in [(a,False),(b,True)]:
    with zipfile.ZipFile(path,'x') as z:
     for n in APK_NAMES:z.writestr(n,b'fixture')
     if signed:z.writestr('META-INF/TEST.RSA',b'synthetic-signature-placeholder')
   self.assertEqual(p.zip_entries(a,'apk'),p.zip_entries(b,'apk'))
   with zipfile.ZipFile(b,'a') as z:z.writestr('assets/fixture-profile.json',b'synthetic')
   with self.assertRaises(p.Refusal):p.zip_entries(b,'apk')
 def test_unsafe_zip_and_missing_abi(self):
  for bad in ['../source.rs','assets/licenses/private.pdb','assets/licenses/signing.jks','/absolute']:
   with tempfile.TemporaryDirectory() as d:
    a=pathlib.Path(d)/'a.apk'
    with zipfile.ZipFile(a,'x') as z:
     for n in APK_NAMES+[bad]:z.writestr(n,b'fixture')
    with self.assertRaises(p.Refusal):p.zip_entries(a,'apk')
  with tempfile.TemporaryDirectory() as d:
   a=pathlib.Path(d)/'a.apk'
   with zipfile.ZipFile(a,'x') as z:
    for n in APK_NAMES[:-1]:z.writestr(n,b'fixture')
   with self.assertRaises(p.Refusal):p.zip_entries(a,'apk')
 def test_exact_metadata(self):
  m={'name':p.APK,'size':6,'sha256':'a'*64};a={'id':123,'name':p.APK,'size':6,'digest':'sha256:'+'a'*64,'state':'uploaded'}
  self.assertEqual(p.by_id({'assets':[a]},123,m),a)
  for k,v in [('name','other'),('size',7),('state','new'),('digest','sha256:'+'b'*64)]:
   with self.assertRaises(p.Refusal):p.by_id({'assets':[{**a,k:v}]},123,m)
 def test_scope_and_preview_domain(self):
  en={'GITHUB_REPOSITORY':p.REPO,'GITHUB_REF':'refs/heads/main','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_SHA':'a'*40,'GITHUB_RUN_ID':'123','GITHUB_RUN_ATTEMPT':'1'}
  with patch.dict(os.environ,en,clear=True):
   p.scope();self.assertEqual(p.tag(),'mr2-preview-v2.0.0-preview.1-123-1');self.assertNotEqual(p.DOMAIN,b'MiniRoute/update/stable/2\0')
  with patch.dict(os.environ,{**en,'GITHUB_EVENT_NAME':'push'},clear=True):
   with self.assertRaises(p.Refusal):p.scope()
 def test_draft_create_mock_make_latest_false(self):
  en={'GITHUB_REPOSITORY':p.REPO,'GITHUB_REF':'refs/heads/main','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_SHA':'a'*40,'GITHUB_RUN_ID':'123','GITHUB_RUN_ATTEMPT':'1'}
  with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,{**en,'GITHUB_OUTPUT':str(pathlib.Path(d)/'out')},clear=True):
   with patch.object(p,'api',return_value={'id':9}) as ap,patch.object(p,'release',return_value={}),patch.object(p,'latest',return_value=1):
    ap.side_effect=[[],{}, {'id':9}];p.create()
    m=ap.call_args.args[2];self.assertTrue(m['draft']);self.assertTrue(m['prerelease']);self.assertEqual(m['make_latest'],'false');self.assertEqual(m['target_commitish'],'a'*40)
 def test_portable_windows_filename_and_no_source(self):
  # Build a synthetic PE-shaped fixture, replace fixed DLL hash only in test.
  pe=bytearray(70);pe[:2]=b'MZ';pe[60:64]=(64).to_bytes(4,'little');pe[64:]=b'PE\x00\x00\x64\x86'
  with tempfile.TemporaryDirectory() as d:
   d=pathlib.Path(d);bundle=d/'bundle';bundle.mkdir();(bundle/'miniroute-windows2.exe').write_bytes(pe);(bundle/'wintun.dll').write_bytes(pe)
   names=['Wintun-0.14.1/LICENSE.txt','OISD/OISD-LICENSE.txt','OISD/OISD-NOTICE.md','cargo/quiche-0.30.2/COPYING','cargo/boring-sys-5.7.2/deps/boringssl/LICENSE']
   for n in names:
    q=bundle/'licenses'/n;q.parent.mkdir(parents=True,exist_ok=True);q.write_text('fixture')
   (bundle/'self-test-result.txt').write_text('must not distribute')
   (bundle/'miniroute-windows2.pdb').write_text('must not distribute')
   with patch.object(p,'WINTUN',hashlib.sha256(pe).hexdigest()):
    out=d/p.WIN;p.package_windows(bundle,out);self.assertEqual(set(p.zip_entries(out,'windows')),{'miniroute-windows2.exe','wintun.dll','README.txt'}|{'licenses/'+n for n in names})
if __name__=='__main__':unittest.main()
