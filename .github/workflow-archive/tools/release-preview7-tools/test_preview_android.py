"""Synthetic mock tests only. Never invoke GitHub/signing or network."""
import hashlib,json,os,pathlib,struct,tempfile,unittest,zipfile,zlib
from unittest.mock import patch
import preview_android as p
APK_NAMES=['AndroidManifest.xml','resources.arsc','classes.dex','lib/arm64-v8a/libminiroute_android.so','lib/x86_64/libminiroute_android.so','assets/licenses/OISD-LICENSE.txt','assets/licenses/OISD-NOTICE.md']
ENV={'GITHUB_REPOSITORY':p.REPO,'GITHUB_REF':'refs/heads/main','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_SHA':'a'*40,'GITHUB_WORKFLOW_SHA':'a'*40,'GITHUB_WORKFLOW_REF':p.REPO+'/'+p.STAGE_WORKFLOW+'@refs/heads/main','MR_APPROVED_PRIVATE_SHA':'b'*40,'GITHUB_RUN_ID':'123','GITHUB_RUN_ATTEMPT':'1'}
PROMO={**ENV,'MR_PROMOTION':'1','GITHUB_RUN_ID':'456','GITHUB_SHA':'c'*40,'GITHUB_WORKFLOW_SHA':'c'*40,'GITHUB_WORKFLOW_REF':p.REPO+'/'+p.PROMOTE_WORKFLOW+'@refs/heads/main','MR_REVIEWED_PRIVATE_SHA':'b'*40,'MR_REVIEWED_PUBLIC_SHA':'a'*40,'MR_REVIEWED_RUN_ID':'123','MR_REVIEWED_ATTEMPT':'1','MR_REVIEWED_RELEASE_ID':'9','MR_REVIEWED_PROVENANCE_ID':'5','MR_REVIEWED_PROVENANCE_SHA':'d'*64,'MR_REVIEWED_PROVENANCE_SIZE':'500'}
sha=lambda x:hashlib.sha256(x).hexdigest()
class DryTests(unittest.TestCase):
 def test_scope_and_stage_tag(self):
  with patch.dict(os.environ,ENV,clear=True):p.scope();self.assertEqual(p.tag(),'mr2-preview-v2.0.0-preview.7-123-1')
  with patch.dict(os.environ,PROMO,clear=True):p.scope();self.assertEqual(p.tag(),'mr2-preview-v2.0.0-preview.7-123-1');self.assertEqual(p.stage_revision(),'a'*40)
  for override in [{'GITHUB_EVENT_NAME':'push'},{'MR_REVIEWED_PRIVATE_SHA':'REVIEW_REQUIRED'},{'GITHUB_WORKFLOW_SHA':'e'*40},{'GITHUB_WORKFLOW_REF':'other.yml'}]:
   with patch.dict(os.environ,{**PROMO,**override},clear=True):
    with self.assertRaises(p.Refusal):p.scope()
 def test_actual_reviewed_run_steps(self):
  run={'id':123,'run_attempt':1,'status':'completed','conclusion':'success','event':'workflow_dispatch','head_branch':'main','head_sha':'a'*40,'path':p.STAGE_WORKFLOW,'head_repository':{'full_name':p.REPO},'repository':{'full_name':p.REPO}}
  steps=[{'name':n,'status':'completed','conclusion':'success'} for n in p.REQUIRED_STEPS];job={'total_count':1,'jobs':[{'name':p.STAGE_JOB,'status':'completed','conclusion':'success','steps':steps}]}
  with patch.dict(os.environ,PROMO,clear=True):
   with patch.object(p,'api',side_effect=[run,job]):p.check_stage_run()
   for k,v in [('conclusion','failure'),('event','push'),('run_attempt',2),('head_sha','e'*40),('path','other.yml'),('head_repository',{'full_name':'other/repo'})]:
    with patch.object(p,'api',return_value={**run,k:v}):
     with self.assertRaises(p.Refusal):p.check_stage_run()
   for step_name in ('Required isolated native visual smoke','Required isolated production H3 TUN fixture','Required isolated H3-to-H2 fallback fixture','Required isolated enrolled alternate H3 fixture','Required isolated enrolled IPv4-to-IPv6 H3 runtime fixture','Required isolated enrolled IPv4-to-IPv6 H2 and opt-in pre-consent refresh fixture','Fail closed unless ALL SIX independent visual and runtime gates passed','Stage exact checked candidate and screenshots; no publication'):
    bad=[{**s,'conclusion':'skipped'} if s['name']==step_name else s for s in steps]
    with patch.object(p,'api',side_effect=[run,{'total_count':1,'jobs':[{**job['jobs'][0],'steps':bad}]}]):
     with self.assertRaises(p.Refusal):p.check_stage_run()
 def test_each_gate_required_and_ordered(self):
  run={'id':123,'run_attempt':1,'status':'completed','conclusion':'success','event':'workflow_dispatch','head_branch':'main','head_sha':'a'*40,'path':p.STAGE_WORKFLOW,'head_repository':{'full_name':p.REPO},'repository':{'full_name':p.REPO}}
  steps=[{'name':n,'status':'completed','conclusion':'success'} for n in p.REQUIRED_STEPS]
  def check(rows):
   job={'total_count':1,'jobs':[{'name':p.STAGE_JOB,'status':'completed','conclusion':'success','steps':rows}]}
   with patch.object(p,'api',side_effect=[run,job]):
    with self.assertRaises(p.Refusal):p.check_stage_run()
  with patch.dict(os.environ,PROMO,clear=True):
   for i in range(len(steps)):
    check(steps[:i]+steps[i+1:]);check(steps[:i]+[steps[i]]+steps[i:]);check(steps[:i]+[{**steps[i],'conclusion':'failure'}]+steps[i+1:])
   check(list(reversed(steps)))
 def test_required_both_abis_and_exact_placeholder(self):
  for missing in ('lib/arm64-v8a/libminiroute_android.so','lib/x86_64/libminiroute_android.so'):
   with tempfile.TemporaryDirectory() as d:
    a=pathlib.Path(d)/'a.apk'
    with zipfile.ZipFile(a,'x') as z:
     for n in APK_NAMES:
      if n!=missing:z.writestr(n,b'fixture')
    with self.assertRaises(p.Refusal):p.zip_entries(a)
  with patch.dict(os.environ,{**ENV,'MR_APPROVED_PRIVATE_SHA':'REVIEW_REQUIRED_PRIVATE_SHA'},clear=True):
   with self.assertRaises(p.Refusal):p.scope()
 def test_payload_equivalence_and_leaks(self):
  with tempfile.TemporaryDirectory() as d:
   a,b=pathlib.Path(d)/'a.apk',pathlib.Path(d)/'b.apk'
   for f,signed in [(a,False),(b,True)]:
    with zipfile.ZipFile(f,'x') as z:
     for n in APK_NAMES:z.writestr(n,b'fixture')
     if signed:z.writestr('META-INF/TEST.RSA',b'placeholder')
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
 def test_exact_metadata(self):
  m={'name':p.LIGHT,'size':6,'sha256':'a'*64};a={'id':123,'name':p.LIGHT,'size':6,'digest':'sha256:'+'a'*64,'state':'uploaded'}
  self.assertEqual(p.by_id({'assets':[a]},123,m),a)
  for k,v in [('name','other'),('size',7),('state','new'),('digest','sha256:'+'b'*64)]:
   with self.assertRaises(p.Refusal):p.by_id({'assets':[{**a,k:v}]},123,m)
 def test_png_crc_and_dimensions(self):
  def chunk(k,data):return struct.pack('>I',len(data))+k+data+struct.pack('>I',zlib.crc32(k+data)&0xffffffff)
  def png(w):return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>II5B',w,1920,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(b'\x00'*(w*3+1)*1920))+chunk(b'IEND',b'')
  with tempfile.TemporaryDirectory() as d:
   f=pathlib.Path(d)/p.DARK;f.write_bytes(png(1080));self.assertEqual(p.check_png(f),(1080,1920));f.write_bytes(png(40))
   with self.assertRaises(p.Refusal):p.check_png(f)
   f.write_bytes(png(1080)[:-1]+b'\xff')
   with self.assertRaises(p.Refusal):p.check_png(f)
 def test_previous_and_stable_guard(self):
  r={'id':p.PREVIOUS_ID,'tag_name':p.PREVIOUS_TAG,'draft':False,'prerelease':True,'assets':[{'name':p.PREVIOUS_APK,'digest':'sha256:'+p.PREVIOUS_SHA,'size':p.PREVIOUS_SIZE},{'name':p.CERTFILE,'digest':'sha256:'+sha((p.CERT+'\n').encode())}]}
  with patch.object(p,'api',return_value=r):p.check_previous_release()
  with patch.object(p,'api',return_value={**r,'assets':[]}):
   with self.assertRaises(p.Refusal):p.check_previous_release()
  with patch.object(p,'api',return_value={'id':99,'tag_name':'v1.40','prerelease':False,'draft':False}):
   with self.assertRaises(p.Refusal):p.latest()
 def test_stage_creates_only_unpublished_draft(self):
  with patch.dict(os.environ,ENV,clear=True),patch.object(p,'api',side_effect=[[],{}, {'id':9}]) as ap,patch.object(p,'release',return_value={}),patch.object(p,'latest',return_value=p.EXPECTED_STABLE_ID),patch.object(p,'check_previous_release'):
   self.assertEqual(p.create(),9);m=ap.call_args.args[2];self.assertTrue(m['draft']);self.assertTrue(m['prerelease']);self.assertEqual(m['make_latest'],'false');self.assertEqual(m['target_commitish'],'a'*40)
 def test_promotion_removes_all_staging_before_publish(self):
  # Simulate authenticated reviewed metadata and signing; no real key or API.
  with patch.dict(os.environ,PROMO,clear=True):tag=p.tag()
  vals={n:('fake '+n).encode() for n in p.STAGED};assets=[];staged={}
  for i,n in enumerate(sorted(p.STAGED),100):
   m={'id':i,'name':n,'size':len(vals[n]),'sha256':sha(vals[n])};staged[n]=m;assets.append({**m,'digest':'sha256:'+m['sha256'],'state':'uploaded'})
  def record(rid,d):
   self.assertEqual(rid,9)
   for n,b in vals.items():(d/n).write_bytes(b)
   return {},staged
  def fake_sign(src,dst):dst.write_bytes(b'signed bytes')
  def fake_sig(src,dst):dst.write_bytes(b'x'*64)
  def upload(rid,path,n):
   vals[n]=path.read_bytes();m={'name':n,'size':len(vals[n]),'sha256':sha(vals[n])};i=200+len(assets);assets.append({'id':i,**m,'digest':'sha256:'+m['sha256'],'state':'uploaded'});return i,m
  def download(rid,aid,meta,path):path.write_bytes(vals[meta['name']])
  deletes=[]
  def api(method,path,data=None,status=200):
   if method=='DELETE':
    i=int(path.split('/')[-1]);self.assertIn(i,[m['id'] for m in staged.values()]);deletes.append(i);assets[:]=[a for a in assets if a['id']!=i]
   elif method=='PATCH':
    self.assertEqual(path,'/releases/9');self.assertEqual(set(a['name'] for a in assets),p.FINAL);self.assertEqual(set(deletes),{m['id'] for m in staged.values()});self.assertTrue(data['prerelease']);self.assertFalse(data['draft']);self.assertEqual(data['make_latest'],'false')
   else:self.fail('Unexpected API mutation')
  with patch.dict(os.environ,PROMO,clear=True),patch.object(p,'reviewed_record',side_effect=record),patch.object(p,'sign_apk',side_effect=fake_sign),patch.object(p,'sign_manifest',side_effect=fake_sig),patch.object(p,'upload',side_effect=upload),patch.object(p,'download',side_effect=download),patch.object(p,'check_apk',return_value={'placeholder':(1,'x')}),patch.object(p,'cmd',return_value=b''),patch.object(p,'check_stage_run'),patch.object(p,'check_previous_release'),patch.object(p,'latest',return_value=p.EXPECTED_STABLE_ID),patch.object(p,'release',side_effect=lambda *a,**kw:{'assets':assets.copy()}),patch.object(p,'api',side_effect=api),patch('builtins.print'):p.promote()
  self.assertEqual(set(a['name'] for a in assets),p.FINAL)
if __name__=='__main__':unittest.main()
