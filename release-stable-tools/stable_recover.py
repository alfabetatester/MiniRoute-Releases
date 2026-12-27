#!/usr/bin/env python3
"""One-shot recovery of already-signed, independently verified 2.0.0 draft.
No signing keys, upload, create-release or overwrite path exists here.
"""
import os,re,json,tempfile,subprocess
from pathlib import Path
import android_candidate as a
import android_visual_review as visual
import stable_publish as s
req=a.req
RELEASE_ID=500080805
FAILED_RUN=52181963751
ORIGINAL_COMMIT='63560480296b00402d9d41a2fa5f4cc68fe80b1f'
DRAFT_SEGMENT='untagged-1d790c229527d4476360'
# These hashes and sizes were independently downloaded and validated from the owner-only draft.
ASSETS={
 a.APK: (54410322,'4c2d9b8667aea5aff3c85a350435afab7107d62ae30afc5b68009a224284d3c0'),
 s.WINDOWS: (6422587,'1e476689c28001957e123c49199c62e968cf0fc61981b6e95f4efa9c2efb49fb'),
 s.INDEX: (854,'f3d5fdd603e2b38a722d2ec50f901caed575530d59b335ca4abf2a3a3636d769'),
 a.SUMS: (194,'bf9d5b3fb71af3c212c5ed8c3807f0d0d7a8ba74b8af35aeef3aca6c2cf82e72'),
 a.CERTFILE: (65,'de4441ef2e2f6e557e9dee2f19fb1f7d564d2561ce2442937e84efe10f8a9847'),
}
ASSET_IDS={a.APK:954821760,s.WINDOWS:954822832,s.INDEX:954823731,a.SUMS:954823591,a.CERTFILE:954823662}

def expected():
    req(set(ASSET_IDS)==s.FINAL and len(set(ASSET_IDS.values()))==5,'Missing immutable final asset IDs')
    return {n:{'name':n,'size':v[0],'sha256':v[1]} for n,v in ASSETS.items()}

def prior_run():
    r=a.api('GET',f'/actions/runs/{FAILED_RUN}')
    req(r.get('id')==FAILED_RUN and r.get('run_attempt')==1 and r.get('status')=='completed' and r.get('conclusion')=='failure' and r.get('event')=='workflow_dispatch' and r.get('head_branch')=='main' and r.get('head_sha')==ORIGINAL_COMMIT and r.get('path')==a.PROMOTE_WORKFLOW and (r.get('head_repository') or {}).get('full_name')==a.REPO and (r.get('repository') or {}).get('full_name')==a.REPO,'Original failed promotion identity mismatch')
    q=a.api('GET',f'/actions/runs/{FAILED_RUN}/attempts/1/jobs?per_page=100')
    req(q.get('total_count')==1 and len(q.get('jobs',[]))==1,'Original promotion inventory mismatch')
    j=q['jobs'][0];req(j.get('name')=='promote' and j.get('status')=='completed' and j.get('conclusion')=='failure','Original promotion state mismatch')
    checks={'Checkout reviewed public combined release helper':'success','Require immutable review pins and local helper tests':'success','Checkout the exact deployed production stable verifier':'success','Build exact native stable index verifier without signing secrets':'success','Provision pinned APK signing tools':'success','Verify both exact native review drafts, sign, publish stable only and verify client index':'failure','Remove private source and temporary verifier':'success'}
    for name,status in checks.items():
        rows=[x for x in j.get('steps',[]) if x.get('name')==name];req(len(rows)==1 and rows[0].get('status')=='completed' and rows[0].get('conclusion')==status,'Original failed promotion gate mismatch')

def inventory(r,*,draft):
    metas=expected();assets=r.get('assets',[])
    req(len(assets)==5 and {x.get('name') for x in assets}==s.FINAL,'Unexpected existing final assets')
    segment=DRAFT_SEGMENT if draft else s.TAG
    for n,m in metas.items():
        asset=a.by_id(r,ASSET_IDS[n],m)
        req(asset.get('browser_download_url')==f'https://github.com/{a.REPO}/releases/download/{segment}/{n}','Unexpected existing final asset URL')
    return metas

def draft(rid):
    req(rid==RELEASE_ID,'Wrong recovery release ID')
    r=s.final_release(rid,draft=True);inventory(r,draft=True);return r

def verify_payloads(d,android_dir,windows_record):
    metas=expected()
    for n,m in metas.items():req(a.item_meta(d/n,n)==m,'Existing final bytes changed')
    req(a.check_apk(d/a.APK,True)==a.check_apk(android_dir/a.UNSIGNED,False),'Existing signed APK differs from original fixture-tested candidate')
    req(metas[s.WINDOWS]['sha256']==windows_record['assets'][s.WINDOWS]['sha256'] and metas[s.WINDOWS]['size']==windows_record['assets'][s.WINDOWS]['size'],'Existing signed index Windows ZIP differs from exact native test')
    s.verify_windows_zip(d/s.WINDOWS,windows_record)
    payload=s.jbytes(s.index_payload(metas[a.APK],metas[s.WINDOWS]));data=(d/s.INDEX).read_bytes();s.verify_envelope(data,payload)
    req((d/a.SUMS).read_bytes()==(metas[a.APK]['sha256']+'  '+a.APK+'\n'+metas[s.WINDOWS]['sha256']+'  '+s.WINDOWS+'\n').encode('ascii'),'Existing checksums changed')
    req((d/a.CERTFILE).read_bytes()==(a.CERT+'\n').encode('ascii'),'Existing signer record changed')
    verifier=Path(a.env('MR_STABLE_INDEX_VERIFIER'));req(verifier.is_absolute() and verifier.is_file() and not verifier.is_symlink(),'Native verifier absent')
    p=subprocess.run([str(verifier),str(d/s.INDEX)],env={'PATH':os.environ.get('PATH','/usr/bin:/bin')},capture_output=True,timeout=60)
    req(p.returncode==0 and p.stdout.strip()==b'MR_STABLE_NATIVE_INDEX_VERIFIED','Native updater rejected existing signed index')
    return data,metas

def publish_existing(metas):
    prior_run();a.check_stage_run();visual.reviewed_run();s.windows_run();s.legacy();s.absent_index()
    req(inventory(draft(RELEASE_ID),draft=True)==metas,'Draft no longer matches approved exact assets')
    a.api('PATCH',f'/releases/{RELEASE_ID}',{'draft':False,'prerelease':False,'make_latest':'false'})
    req(inventory(s.final_release(RELEASE_ID,draft=False),draft=False)==metas,'Published final assets changed')
    s.legacy();s.absent_index()

def main():
    a.scope();req(a.promoting() and a.VERSION==s.VERSION and a.CODE=='20009' and a.DOMAIN==b'MiniRoute/update/stable/2\0','Wrong recovery scope')
    req(a.env('MR_FINAL_TARGET_SHA')==ORIGINAL_COMMIT,'Wrong original final target')
    req(not any(os.environ.get(k) for k in ('MINIROUTE_BETA_KEYSTORE_B64','MINIROUTE_BETA_STORE_PASSWORD','MINIROUTE_BETA_KEY_ALIAS','MINIROUTE_BETA_KEY_PASSWORD','MINIROUTE_RULES_SIGNING_KEY')),'Signing secrets must never enter recovery')
    prior_run();s.legacy();s.absent_index();draft(RELEASE_ID)
    with tempfile.TemporaryDirectory() as td:
        d=Path(td);android_dir=d/'android';windows_dir=d/'windows';review_dir=d/'visual';final=d/'final'
        for path in (android_dir,windows_dir,review_dir,final):path.mkdir(mode=0o700)
        original,assets=a.reviewed_record(a.ident('MR_REVIEWED_RELEASE_ID'),android_dir)
        visual.verify_reviewed_visual(review_dir,original,assets)
        wr=s.reviewed_windows(windows_dir)
        for n,m in expected().items():a.download(RELEASE_ID,ASSET_IDS[n],m,final/n,verify_release=draft)
        data,metas=verify_payloads(final,android_dir,wr)
        print('Existing draft APK signer, fixture payload, Windows native binary, checksums and signed index reverified; no signing or uploading.')
        publish_existing(metas)
        print(f'Verified public stable release {RELEASE_ID}; Android SHA256 {metas[a.APK]["sha256"]}; Windows SHA256 {metas[s.WINDOWS]["sha256"]}')
        commit=s.commit_index(data,RELEASE_ID,metas)
        print(f'Verified signed stable index commit {commit}; index SHA256 {s.sha(data)}')
        s.verify_raw(data)
        print('MiniRoute stable 2.0.0 published, client index verified, legacy Latest preserved.')
if __name__=='__main__':
    try:main()
    except a.Refusal as e:print('Stable recovery gate refused:',str(e));raise SystemExit(1)
    except Exception as e:print('Stable recovery failed; inspect verified release/index state before any retry.',type(e).__name__);raise SystemExit(1)
