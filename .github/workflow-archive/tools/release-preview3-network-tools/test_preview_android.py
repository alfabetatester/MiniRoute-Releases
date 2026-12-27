"""Local synthetic/mock tests only: no API, signing material or network."""
import hashlib,json,os,pathlib,tempfile,unittest,zipfile
from unittest.mock import patch
import preview_android as p
APK_NAMES=['AndroidManifest.xml','resources.arsc','classes.dex','lib/arm64-v8a/libminiroute_android.so','lib/x86_64/libminiroute_android.so','assets/licenses/OISD-LICENSE.txt','assets/licenses/OISD-NOTICE.md']
ENV={'GITHUB_REPOSITORY':p.REPO,'GITHUB_REF':'refs/heads/main','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_SHA':'a'*40,'GITHUB_WORKFLOW_SHA':'a'*40,'GITHUB_WORKFLOW_REF':p.REPO+'/.github/workflows/quiche-preview3-network-release.yml@refs/heads/main','MR_APPROVED_PRIVATE_SHA':'b'*40,'GITHUB_RUN_ID':'123','GITHUB_RUN_ATTEMPT':'1'}
class DraftTests(unittest.TestCase):
 def test_payload_equivalence_and_leaks(self):
  with tempfile.TemporaryDirectory() as d:
   a,b=pathlib.Path(d)/'a.apk',pathlib.Path(d)/'b.apk'
   for path,signed in [(a,False),(b,True)]:
    with zipfile.ZipFile(path,'x') as z:
     for n in APK_NAMES:z.writestr(n,b'fixture')
     if signed:z.writestr('META-INF/TEST.RSA',b'synthetic-signature-placeholder')
   self.assertEqual(p.zip_entries(a),p.zip_entries(b))
   with zipfile.ZipFile(b,'a') as z:z.writestr('assets/fixture-profile.json',b'synthetic')
   with self.assertRaises(p.Refusal):p.zip_entries(b)
 def test_unsafe_zip_and_missing_abi(self):
  for bad in ['../source.rs','assets/licenses/private.pdb','assets/licenses/signing.jks','/absolute','assets/licenses/blob.json']:
   with tempfile.TemporaryDirectory() as d:
    a=pathlib.Path(d)/'a.apk'
    with zipfile.ZipFile(a,'x') as z:
     for n in APK_NAMES+[bad]:z.writestr(n,b'fixture')
    with self.assertRaises(p.Refusal):p.zip_entries(a)
  with tempfile.TemporaryDirectory() as d:
   a=pathlib.Path(d)/'a.apk'
   with zipfile.ZipFile(a,'x') as z:
    for n in APK_NAMES[:-1]:z.writestr(n,b'fixture')
   with self.assertRaises(p.Refusal):p.zip_entries(a)
 def test_exact_metadata(self):
  m={'name':p.APK,'size':6,'sha256':'a'*64};a={'id':123,'name':p.APK,'size':6,'digest':'sha256:'+'a'*64,'state':'uploaded'}
  self.assertEqual(p.by_id({'assets':[a]},123,m),a)
  for k,v in [('name','other'),('size',7),('state','new'),('digest','sha256:'+'b'*64)]:
   with self.assertRaises(p.Refusal):p.by_id({'assets':[{**a,k:v}]},123,m)
 def test_preview_scope_and_version_continuity(self):
  with patch.dict(os.environ,ENV,clear=True):
   p.scope();self.assertEqual(p.tag(),'mr2-preview-v2.0.0-preview.3-123-1');self.assertNotEqual(p.DOMAIN,b'MiniRoute/update/stable/2\0');self.assertEqual(p.PACKAGE,'org.miniroute.quiche');self.assertEqual(int(p.CODE),20003);self.assertEqual(p.PREVIOUS_CODE,20002)
  for override in [{'GITHUB_EVENT_NAME':'push'},{'MR_APPROVED_PRIVATE_SHA':'__REVIEWED_PREVIEW2_PRIVATE_SHA__'}]:
   with patch.dict(os.environ,{**ENV,**override},clear=True):
    with self.assertRaises(p.Refusal):p.scope()
 def test_previous_release_and_stable_guard(self):
  r={'tag_name':p.PREVIOUS_TAG,'draft':False,'prerelease':True,'assets':[{'name':p.PREVIOUS_APK,'digest':'sha256:'+p.PREVIOUS_SHA,'size':p.PREVIOUS_SIZE},{'name':p.CERTFILE,'digest':'sha256:'+hashlib.sha256((p.CERT+'\n').encode()).hexdigest()}]}
  with patch.object(p,'api',return_value=r):p.check_previous_release()
  with patch.object(p,'api',return_value={**r,'assets':[]}):
   with self.assertRaises(p.Refusal):p.check_previous_release()
  with patch.object(p,'api',return_value={'id':p.EXPECTED_STABLE_ID,'tag_name':'v1.39','prerelease':False,'draft':False}):self.assertEqual(p.latest(),p.EXPECTED_STABLE_ID)
  with patch.object(p,'api',return_value={'id':99,'tag_name':'v1.40','prerelease':False,'draft':False}):
   with self.assertRaises(p.Refusal):p.latest()
 def test_create_mock_make_latest_false(self):
  with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,{**ENV,'GITHUB_OUTPUT':str(pathlib.Path(d)/'out')},clear=True):
   with patch.object(p,'api',side_effect=[[],{}, {'id':9}]) as ap,patch.object(p,'release',return_value={}),patch.object(p,'latest',return_value=p.EXPECTED_STABLE_ID),patch.object(p,'check_previous_release'):
    p.create();m=ap.call_args.args[2];self.assertTrue(m['draft']);self.assertTrue(m['prerelease']);self.assertEqual(m['make_latest'],'false');self.assertEqual(m['target_commitish'],'a'*40)
 def test_publish_mock_removes_only_known_unsigned_asset(self):
  # Synthetic authenticated inventory and signature verifier mock; no real cryptographic signing.
  with patch.dict(os.environ,ENV,clear=True):tag=p.tag()
  vals={p.UNSIGNED:b'unsigned-candidate',p.APK:b'signed-candidate',p.SIG:b'x'*64,p.CERTFILE:(p.CERT+'\n').encode()}
  sha=lambda x:hashlib.sha256(x).hexdigest()
  am={'name':p.APK,'size':len(vals[p.APK]),'sha256':sha(vals[p.APK]),'package':p.PACKAGE,'version_code':20003,'signer_sha256':p.CERT}
  vals[p.MANIFEST]=json.dumps({'schema':1,'channel':'preview','version':p.VERSION,'tag':tag,'run_id':123,'public_revision':'a'*40,'android':am},sort_keys=True,separators=(',',':')).encode()+b'\n'
  vals[p.SUMS]=(am['sha256']+'  '+p.APK+'\n').encode()
  mapping=[(p.UNSIGNED,'ANDROID'),(p.APK,'APK'),(p.MANIFEST,'MANIFEST'),(p.SIG,'SIG'),(p.SUMS,'SUMS'),(p.CERTFILE,'CERT')]
  env={**ENV,'DRAFT_ID':'9','LATEST_ID':str(p.EXPECTED_STABLE_ID)};assets=[]
  for index,(name,prefix) in enumerate(mapping,100):
   meta={'id':index,'name':name,'size':len(vals[name]),'digest':'sha256:'+sha(vals[name]),'state':'uploaded'};assets.append(meta);env.update({prefix+'_ID':str(index),prefix+'_SIZE':str(meta['size']),prefix+'_SHA':sha(vals[name])})
  initial={'assets':assets};final={'assets':assets[1:]}
  def download(rid,aid,meta,path):self.assertEqual(rid,9);path.write_bytes(vals[meta['name']])
  def verify(args):self.assertEqual(pathlib.Path(args[args.index('-in')+1]).read_bytes(),p.DOMAIN+vals[p.MANIFEST]);return b''
  with patch.dict(os.environ,env,clear=True),patch.object(p,'check_previous_release'),patch.object(p,'latest',return_value=p.EXPECTED_STABLE_ID),patch.object(p,'release',side_effect=[initial,initial,final,final]),patch.object(p,'download',side_effect=download),patch.object(p,'cmd',side_effect=verify),patch.object(p,'api') as api,patch('builtins.print'):
   p.publish();self.assertEqual(api.call_count,2);self.assertEqual(api.call_args_list[0].args,('DELETE','/releases/assets/100'));self.assertEqual(api.call_args_list[1].args[:2],('PATCH','/releases/9'));self.assertEqual(api.call_args_list[1].args[2]['make_latest'],'false');self.assertTrue(api.call_args_list[1].args[2]['prerelease']);self.assertFalse(api.call_args_list[1].args[2]['draft'])
if __name__=='__main__':unittest.main()

