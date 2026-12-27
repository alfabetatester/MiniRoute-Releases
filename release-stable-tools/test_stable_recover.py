import unittest,os
from unittest.mock import patch
import stable_recover as r
import stable_publish as s
import android_candidate as a

class RecoverTests(unittest.TestCase):
 def release(self,draft):
  segment=r.DRAFT_SEGMENT if draft else s.TAG
  assets=[{'id':r.ASSET_IDS[n],'state':'uploaded','name':n,'size':m['size'],'digest':'sha256:'+m['sha256'],'browser_download_url':f'https://github.com/{a.REPO}/releases/download/{segment}/{n}'} for n,m in r.expected().items()]
  return {'id':r.RELEASE_ID,'assets':assets,'draft':draft,'prerelease':False,'target_commitish':r.ORIGINAL_COMMIT,'tag_name':s.TAG}
 def test_draft_url_and_public_url_are_distinct(self):
  self.assertEqual(r.inventory(self.release(True),draft=True),r.expected())
  self.assertEqual(r.inventory(self.release(False),draft=False),r.expected())
  for x,draft in [(self.release(True),False),(self.release(False),True)]:
   with self.assertRaises(a.Refusal):r.inventory(x,draft=draft)
 def test_each_mutated_id_sha_size_url_and_inventory_rejected(self):
  for k,v in [('id',42),('digest','sha256:'+'f'*64),('size',1),('browser_download_url','https://example.com/asset')]:
   state=self.release(True);state['assets'][0][k]=v
   with self.assertRaises(a.Refusal):r.inventory(state,draft=True)
  state=self.release(True);state['assets'].pop()
  with self.assertRaises(a.Refusal):r.inventory(state,draft=True)
 def test_publish_only_existing_id_no_upload_or_create(self):
  calls=[]
  def api(method,path,data=None,status=200):calls.append((method,path,data));return {}
  with patch.object(r,'prior_run'),patch.object(a,'check_stage_run'),patch.object(r.visual,'reviewed_run'),patch.object(s,'windows_run'),patch.object(s,'legacy'),patch.object(s,'absent_index'),patch.object(s,'final_release',side_effect=lambda rid,draft:self.release(draft)),patch.object(a,'api',side_effect=api),patch.object(a,'upload',side_effect=AssertionError('no reupload')),patch.object(a,'sign_apk',side_effect=AssertionError('no resign')):
   r.publish_existing(r.expected())
  self.assertEqual(calls,[('PATCH',f'/releases/{r.RELEASE_ID}',{'draft':False,'prerelease':False,'make_latest':'false'})])
 def test_invalid_draft_never_publishes(self):
  state=self.release(True);state['assets'][0]['digest']='sha256:'+'f'*64
  with patch.object(r,'prior_run'),patch.object(a,'check_stage_run'),patch.object(r.visual,'reviewed_run'),patch.object(s,'windows_run'),patch.object(s,'legacy'),patch.object(s,'absent_index'),patch.object(s,'final_release',return_value=state),patch.object(a,'api') as api:
   with self.assertRaises(a.Refusal):r.publish_existing(r.expected())
   api.assert_not_called()
 def test_bound_original_target_not_current_commit(self):
  with patch.dict(os.environ,{'GITHUB_SHA':'1'*40,'MR_FINAL_TARGET_SHA':r.ORIGINAL_COMMIT}),patch.object(a,'api',return_value=self.release(True)):
   self.assertEqual(s.final_release(r.RELEASE_ID,draft=True)['target_commitish'],r.ORIGINAL_COMMIT)
if __name__=='__main__':unittest.main()
