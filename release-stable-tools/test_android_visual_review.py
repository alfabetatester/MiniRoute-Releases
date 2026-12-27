import copy, unittest
import android_candidate as a
import android_visual_review as v

class ReviewTests(unittest.TestCase):
 def fixture(self):
  record={'version':'2.0.0','tag':'candidate','release_id':3,'run_id':4,'run_attempt':1,'public_revision':'a'*40,'private_revision':'b'*40,'debug_signer_sha256':'c'*64}
  assets={n:{'id':i,'name':n,'size':15,'sha256':'d'*64} for i,n in enumerate((a.UNSIGNED,a.DEBUG,a.PROVENANCE),1)}
  p={'schema':1,'candidate':v.candidate_binding(record,assets),'workflow':v.WORKFLOW,'visual_tag':'mr2-stable-android-review-5-1','visual_release_id':6,'run_id':5,'run_attempt':1,'public_revision':'e'*40,'images':{n:{'id':i,'name':n,'size':12,'sha256':'f'*64} for i,n in enumerate((a.LIGHT,a.DARK),7)}}
  return record,assets,p
 def test_visual_binds_entire_original_candidate(self):
  record,assets,p=self.fixture();v.verify_reviewed_record(p,record,assets,5,1,'e'*40,6)
  for n in ('unsigned','debug','provenance'):
   tampered=copy.deepcopy(p);tampered['candidate'][n]['sha256']='0'*64
   with self.assertRaises(a.Refusal):v.verify_reviewed_record(tampered,record,assets,5,1,'e'*40,6)
  with self.assertRaises(a.Refusal):v.verify_reviewed_record(p,record,assets,5,2,'e'*40,6)
  with self.assertRaises(a.Refusal):v.verify_reviewed_record(p,record,assets,5,1,'0'*40,6)
 def test_visual_invalid_images_rejected(self):
  record,assets,p=self.fixture()
  for bad in [{**p,'images':{}},{**p,'images':{**p['images'],a.LIGHT:{**p['images'][a.LIGHT],'size':0}}}]:
   with self.assertRaises(a.Refusal):v.verify_reviewed_record(bad,record,assets,5,1,'e'*40,6)
if __name__=='__main__':unittest.main()
