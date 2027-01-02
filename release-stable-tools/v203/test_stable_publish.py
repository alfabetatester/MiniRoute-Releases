import base64, json, os, struct, tempfile, unittest, zipfile, zlib
from pathlib import Path
from unittest.mock import patch
import stable_publish as s
import android_candidate as a

class StableTests(unittest.TestCase):
 def metas(self):
  return {'name':a.APK,'size':15,'sha256':'a'*64},{'name':s.WINDOWS,'size':17,'sha256':'b'*64}
 def test_reviewed_latest_and_legacy_rollback_independently(self):
  r={'id':a.LEGACY_ID,'tag_name':'v1.39','draft':False,'prerelease':False,'assets':[{'name':'MiniRoute-v1.39.apk','state':'uploaded','size':s.LEGACY_SIZE,'digest':'sha256:'+s.LEGACY_SHA},{'name':a.CERTFILE,'state':'uploaded','size':65,'digest':'sha256:'+s.sha((a.CERT+'\n').encode())}]}
  with patch.object(a,'latest',return_value=a.EXPECTED_STABLE_ID) as latest,patch.object(a,'api',return_value=r) as api:
   s.legacy();latest.assert_called_once_with();api.assert_called_once_with('GET','/releases/tags/v1.39')
  for bad in [{**r,'id':99},{**r,'assets':[]},{**r,'draft':True},{**r,'prerelease':True}]:
   with patch.object(a,'latest',return_value=a.EXPECTED_STABLE_ID),patch.object(a,'api',return_value=bad):
    with self.assertRaises(a.Refusal):s.legacy()
  with patch.object(a,'latest',side_effect=a.Refusal('current Latest changed')),patch.object(a,'api') as api:
   with self.assertRaises(a.Refusal):s.legacy()
   api.assert_not_called()
 def test_index_exact_wire(self):
  x,y=self.metas();p=s.index_payload(x,y)
  self.assertEqual(p,{'schema':1,'product':'MiniRoute','channel':'stable','sequence':4,'version':'2.0.3','tag':'mr2-stable-v2.0.3','android':{'package':'org.miniroute.quiche','version_code':20012,'signer_sha256':a.CERT,'file':a.APK,'size':15,'sha256':'a'*64},'windows':{'arch':'x86_64','file':s.WINDOWS,'size':17,'sha256':'b'*64}})
  for bad in [{**x,'name':'other.apk'},{**x,'size':0},{**x,'sha256':'X'*64},{**x,'size':(128<<20)+1}]:
   with self.assertRaises(a.Refusal):s.index_payload(bad,y)
  self.assertEqual(a.DOMAIN,b'MiniRoute/update/stable/2\0')
 def test_envelope_structural_binding(self):
  x,y=self.metas();p=s.jbytes(s.index_payload(x,y))
  e={'payload':base64.b64encode(p).decode(),'signature':base64.b64encode(b'x'*64).decode()}
  self.assertEqual(s.verify_envelope(s.jbytes(e),p),b'x'*64)
  for bad in [{**e,'payload':base64.b64encode(b'different').decode()},{**e,'signature':base64.b64encode(b'x'*63).decode()},{**e,'url':'https://example.test/'}]:
   with self.assertRaises(a.Refusal):s.verify_envelope(s.jbytes(bad),p)
 def record(self):
  return {'schema':1,'platform':'windows-x64','version':'2.0.3','stage_tag':'mr2-stable-windows-stage-12-1','source_base':s.WINDOWS_BASE,'source_overlay':s.WINDOWS_OVERLAY,'public_sha':'a'*40,'run_id':12,'run_attempt':1,'native_gates':{g:True for g in s.WINDOWS_GATES},'wintun':{'authenticode':'Valid','sha256':s.WINTUN_SHA},'exe':{'authenticode':'NotSigned','sha256':'a'*64,'size':10},'assets':{n:{'sha256':'b'*64,'size':12} for n in s.WINDOWS_STAGE-{s.WINDOWS_PROVENANCE}}}
 def test_windows_owner_dispatch_identity(self):
  env={'MR_WINDOWS_RUN_ID':'12','MR_WINDOWS_ATTEMPT':'1','MR_WINDOWS_PUBLIC_SHA':'a'*40}
  run={'id':12,'run_attempt':1,'status':'completed','conclusion':'success','event':'workflow_dispatch','head_branch':'main','head_sha':'a'*40,'path':s.WINDOWS_WORKFLOW,'head_repository':{'full_name':a.REPO},'repository':{'full_name':a.REPO}}
  jobs={'total_count':1,'jobs':[{'name':'windows-stage','status':'completed','conclusion':'success','steps':[{'name':name,'status':'completed','conclusion':'success'} for name in s.WINDOWS_STEPS]}]}
  with patch.dict(os.environ,env,clear=True):
   with patch.object(a,'api',side_effect=[run,jobs]):self.assertEqual(s.windows_run(),(12,1,'a'*40))
   for bad in [{**run,'event':'push'},{**run,'head_sha':'b'*40},{**run,'conclusion':'failure'},{**run,'head_branch':'other'}]:
    with patch.object(a,'api',return_value=bad),self.assertRaises(a.Refusal):s.windows_run()
   with patch.object(a,'api',side_effect=[run,{'total_count':0,'jobs':[]}]),self.assertRaises(a.Refusal):s.windows_run()
 def test_reviewed_asset_id_bound_to_name_size_digest(self):
  meta={'name':s.WINDOWS_PROVENANCE,'size':1261,'sha256':'a'*64}
  row={'id':17,'name':meta['name'],'size':meta['size'],'digest':'sha256:'+meta['sha256'],'state':'uploaded'}
  with patch.dict(os.environ,{},clear=True):
   self.assertEqual(s.reviewed_asset_id({'assets':[row]},meta,'MR_WINDOWS_PROVENANCE_ID'),17)
   for rows in [[],[row,row],[{**row,'id':0}],[{**row,'name':'different.json'}],[{**row,'size':1}],[{**row,'digest':'sha256:'+'b'*64}],[{**row,'state':'new'}]]:
    with self.assertRaises(a.Refusal):s.reviewed_asset_id({'assets':rows},meta,'MR_WINDOWS_PROVENANCE_ID')
  with patch.dict(os.environ,{'MR_WINDOWS_PROVENANCE_ID':'18'},clear=True),self.assertRaises(a.Refusal):
   s.reviewed_asset_id({'assets':[row]},meta,'MR_WINDOWS_PROVENANCE_ID')
 def test_windows_provenance_exact(self):
  p=self.record();s.exact_windows_record(p,12,1,'a'*40)
  for bad in [{**p,'source_base':'f'*40},{**p,'native_gates':{**p['native_gates'],'wintun_receive':False}},{**p,'wintun':{'authenticode':'Unknown','sha256':s.WINTUN_SHA}},{**p,'assets':{}},{**p,'exe':{**p['exe'],'authenticode':'Valid'}}]:
   with self.assertRaises(a.Refusal):s.exact_windows_record(bad,12,1,'a'*40)
 def png(self):
  def chunk(k,data):return struct.pack('>I',len(data))+k+data+struct.pack('>I',zlib.crc32(k+data)&0xffffffff)
  return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>II5B',480,640,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(b'abc'))+chunk(b'IEND',b'')
 def test_windows_screenshot_crc(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/s.WINDOWS_DARK;ok=self.png();p.write_bytes(ok);self.assertEqual(s.windows_png(p),(480,640))
   for bad in [ok[:-1],ok[:-3]+b'abc',b'not PNG']:
    p.write_bytes(bad)
    with self.assertRaises(a.Refusal):s.windows_png(p)
 def pe(self):
  x=bytearray(160);x[:2]=b'MZ';struct.pack_into('<I',x,60,64);x[64:68]=b'PE\0\0';struct.pack_into('<H',x,68,0x8664);struct.pack_into('<H',x,88,0x20b);return bytes(x)
 def test_windows_zip_verified_and_negative(self):
  e=self.pe();dll=e+b'\x00';record=self.record();record['exe']={'authenticode':'NotSigned','size':len(e),'sha256':s.sha(e)}
  req=['licenses/Wintun-0.14.1/LICENSE.txt','licenses/OISD/OISD-LICENSE.txt','licenses/OISD/OISD-NOTICE.md','licenses/cargo/quiche-0.30.2/COPYING','licenses/cargo/boring-sys-5.7.2/deps/boringssl/LICENSE']
  legal={n:b'license' for n in req}
  files={'miniroute-windows2.exe':e,'wintun.dll':dll,'README.md':b'notes','SHA256SUMS.txt':(s.sha(e)+'  miniroute-windows2.exe\n'+s.sha(dll)+'  wintun.dll\n').encode(),**legal}
  with tempfile.TemporaryDirectory() as td,patch.object(s,'WINTUN_SHA',s.sha(dll)):
   p=Path(td)/s.WINDOWS
   def zipit(items):
    with zipfile.ZipFile(p,'w') as z:
     for n,b in items.items():z.writestr(n,b)
   zipit(files);self.assertEqual(s.verify_windows_zip(p,record),s.sha(e))
   for bad in [{**files,'../escape':b'x'},{**files,'README.MD':b'x'},{**files,'wintun.dll':b'not PE'},{n:v for n,v in files.items() if n!=req[0]},{**files,'SHA256SUMS.txt':b'bad'}]:
    zipit(bad)
    with self.assertRaises(a.Refusal):s.verify_windows_zip(p,record)
 def test_publish_only_verified_final_assets(self):
  with tempfile.TemporaryDirectory() as td:
   d=Path(td);metas={};remote={};mutations=[]
   for n in s.FINAL:
    b=n.encode();(d/n).write_bytes(b);metas[n]={'name':n,'sha256':s.sha(b),'size':len(b)}
   def api(method,path,data=None,status=200):
    mutations.append((method,path,data))
    if method=='POST':
     self.assertEqual(path,'/releases');self.assertTrue(data['draft']);self.assertFalse(data['prerelease']);self.assertEqual(data['make_latest'],'false');return {'id':9}
    self.assertEqual(method,'PATCH');self.assertEqual(path,'/releases/9');self.assertEqual(data,{'draft':False,'prerelease':False,'make_latest':'false'});self.assertEqual(set(remote),s.FINAL);return {}
   def upload(rid,path,n,verify_release=None):remote[n]=path.read_bytes();return len(remote),metas[n]
   def release(rid,draft=True):
    return {'draft':draft,'assets':[{'id':i,'name':n,'state':'uploaded','size':len(b),'digest':'sha256:'+s.sha(b),'browser_download_url':f'https://github.com/{a.REPO}/releases/download/{"untagged-fixture" if draft else s.TAG}/{n}'} for i,(n,b) in enumerate(remote.items(),1)]}
   def download(rid,idx,meta,path,verify_release=None):path.write_bytes(remote[meta['name']])
   with patch.dict(os.environ,{'GITHUB_SHA':'a'*40}),patch.object(s,'legacy'),patch.object(s,'previous_index'),patch.object(s,'no_final'),patch.object(a,'api',side_effect=api),patch.object(a,'upload',side_effect=upload),patch.object(a,'download',side_effect=download),patch.object(s,'final_release',side_effect=release),patch.object(a,'check_apk',return_value={}):
    self.assertEqual(s.publish_final(d,metas),9)
   self.assertEqual([x[0] for x in mutations],['POST','PATCH'])
 def test_cas_update_only_after_public_release(self):
  events=[];data=b'index';blob='b'*40;head='c'*40;tree='d'*40;commit='e'*40
  def api(method,path,payload=None,status=200):
   events.append((method,path,payload))
   if path=='/git/blobs':return {'sha':blob}
   if path=='/git/ref/heads/main':return {'object':{'sha':head}}
   if path=='/git/commits/'+head:return {'tree':{'sha':'f'*40}}
   if path=='/git/trees':self.assertEqual(payload['tree'],[{'path':s.INDEX_PATH,'mode':'100644','type':'blob','sha':blob}]);return {'sha':tree}
   if path=='/git/commits':self.assertEqual(payload['parents'],[head]);return {'sha':commit}
   if path=='/git/refs/heads/main':self.assertEqual(payload,{'sha':commit,'force':False});return {}
   if path=='/contents/'+s.INDEX_PATH+'?ref=main':return {'sha':blob,'content':base64.b64encode(data).decode()}
   self.fail(path)
  with patch.object(s,'legacy'),patch.object(s,'previous_index'),patch.object(s,'final_release',return_value={}) as published,patch.object(s,'check_inventory'),patch.object(a,'api',side_effect=api):
   self.assertEqual(s.commit_index(data,9,{}),commit)
   self.assertTrue(all(c.kwargs=={'draft':False} for c in published.call_args_list))
   self.assertEqual(len([e for e in events if e[0]=='PATCH']),1)
 def test_readback_only_retries_exact_previous(self):
  old=b'old';new=b'new';prev='a'*40;blob='b'*40
  def record(sha,b):return {'sha':sha,'content':base64.b64encode(b).decode()}
  with patch.object(s,'PREVIOUS_INDEX_BLOB',prev),patch.object(s,'PREVIOUS_INDEX_SHA',s.sha(old)),patch.object(s.time,'sleep') as sleep:
   with patch.object(a,'api',side_effect=[record(prev,old),record(blob,new)]) as api:
    s.confirm_index_readback(blob,new);self.assertEqual(api.call_count,2);sleep.assert_called_once()
   for bad in [record('c'*40,old),record(prev,b'other'),record(blob,b'other')]:
    with patch.object(a,'api',return_value=bad) as api,self.assertRaises(a.Refusal):
     s.confirm_index_readback(blob,new)
    self.assertEqual(api.call_count,1)
   with patch.object(a,'api',return_value=record(prev,old)) as api,self.assertRaises(a.Refusal):
    s.confirm_index_readback(blob,new)
   self.assertEqual(api.call_count,4)
 def test_index_changed_refuses_before_mutation(self):
  with patch.object(s,'legacy'),patch.object(s,'previous_index',side_effect=a.Refusal('prior index changed')),patch.object(s,'final_release',return_value={}),patch.object(s,'check_inventory'),patch.object(a,'api') as api:
   with self.assertRaises(a.Refusal):s.commit_index(b'index',9,{})
   api.assert_not_called()
 def test_previous_index_exact_bytes(self):
  raw=b'synthetic signed index';blob='a'*40
  with patch.object(a,'check_previous_release'),patch.object(s,'PREVIOUS_INDEX_BLOB',blob),patch.object(s,'PREVIOUS_INDEX_SHA',s.sha(raw)):
   with patch.object(a,'api',return_value={'sha':blob,'content':base64.b64encode(raw).decode()}):
    self.assertEqual(s.previous_index(),raw)
   for mismatch in [{'sha':'b'*40,'content':base64.b64encode(raw).decode()},{'sha':blob,'content':base64.b64encode(b'wrong').decode()}]:
    with patch.object(a,'api',return_value=mismatch),self.assertRaises(a.Refusal):s.previous_index()
if __name__=='__main__':unittest.main()

