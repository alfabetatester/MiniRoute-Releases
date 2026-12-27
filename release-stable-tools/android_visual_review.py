#!/usr/bin/env python3
"""Supplemental visual review of exact prior authenticated Android candidate.
No signing, rebuilding, enrollment, payload mutation or publication.
"""
import argparse,json,os,re
from pathlib import Path
import android_candidate as a

WORKFLOW='.github/workflows/quiche-stable-android-review.yml'
JOB='android-visual-review'
VISUAL_STEPS=('Checkout reviewed visual helper','Require reviewed Android candidate pins','Checkout exact private visual harness','Provision isolated Android visual runtime','Verify original fixture-tested candidate','Run isolated clean visual recapture','Stage owner-only supplemental visual proof','Remove private source and temporary review files')
VISUAL_PROVENANCE='visual-provenance.json'
VISUAL_FILES={a.LIGHT,a.DARK,VISUAL_PROVENANCE}
a.CAPS[VISUAL_PROVENANCE]=32768
req=a.req

def jbytes(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()+b'\n'

def stage_scope():
    req(a.promoting() and a.env('GITHUB_REPOSITORY')==a.REPO and a.env('GITHUB_REF')=='refs/heads/main' and a.env('GITHUB_EVENT_NAME')=='workflow_dispatch','Wrong visual review scope')
    req(a.env('GITHUB_WORKFLOW_REF')==a.REPO+'/'+WORKFLOW+'@refs/heads/main' and a.env('GITHUB_WORKFLOW_SHA')==a.env('GITHUB_SHA'),'Wrong visual review workshop')
    req(a.env('MR_REVIEWED_PRIVATE_SHA')==a.env('MR_APPROVED_PRIVATE_SHA') and re.fullmatch('[0-9a-f]{40}',a.env('MR_REVIEWED_PRIVATE_SHA')) is not None,'Missing original private pin')
    req(re.fullmatch('[0-9a-f]{40}',a.stage_revision()) is not None and re.fullmatch('[0-9a-f]{40}',a.env('GITHUB_SHA')) is not None,'Missing source revision')
    req(a.VERSION=='2.0.0' and a.CODE=='20009','Wrong Android version')

def original(d,download):
    a.check_stage_run();a.check_previous_release();a.latest()
    rid=a.ident('MR_REVIEWED_RELEASE_ID');r=a.release(rid)
    req(len(r['assets'])==5 and {x['name'] for x in r['assets']}==a.STAGED,'Original stage inventory changed')
    meta=a.expected(a.PROVENANCE,'MR_REVIEWED_PROVENANCE');pid=a.ident('MR_REVIEWED_PROVENANCE_ID')
    if download:a.download(rid,pid,meta,d/a.PROVENANCE)
    req(a.item_meta(d/a.PROVENANCE,a.PROVENANCE)==meta,'Original pinned provenance changed')
    a.by_id(r,pid,meta)
    record=json.loads((d/a.PROVENANCE).read_bytes())
    req(set(record)=={'schema','version','tag','run_id','run_attempt','public_revision','private_revision','workflow','release_id','latest_id','debug_signer_sha256','required_steps','assets'},'Unknown original provenance fields')
    expected={'schema':1,'version':a.VERSION,'tag':a.tag(),'run_id':a.stage_run(),'run_attempt':a.stage_attempt(),'public_revision':a.stage_revision(),'private_revision':a.env('MR_REVIEWED_PRIVATE_SHA'),'workflow':a.STAGE_WORKFLOW,'release_id':rid,'latest_id':a.EXPECTED_STABLE_ID,'required_steps':list(a.REQUIRED_STEPS)}
    req({k:record[k] for k in expected}==expected,'Original review provenance mismatch')
    assets=record['assets'];req(set(assets)==a.STAGED-{a.PROVENANCE} and a.HEX.fullmatch(record['debug_signer_sha256']) is not None,'Original provenance inventory invalid')
    for n,m in assets.items():
        req(set(m)=={'id','name','size','sha256'} and type(m['id']) is int and m['id']>0 and m['name']==n and type(m['size']) is int and 0<m['size']<=a.CAPS[n] and a.HEX.fullmatch(m['sha256']) is not None,'Original asset metadata invalid')
        a.by_id(r,m['id'],m)
        if n in (a.UNSIGNED,a.DEBUG):
            if download:a.download(rid,m['id'],m,d/n)
            req(a.item_meta(d/n,n)=={k:m[k] for k in ('name','size','sha256')},'Original APK bytes changed')
    req(a.same_candidate(d/a.UNSIGNED,d/a.DEBUG)==record['debug_signer_sha256'],'Original unsigned/debug payload or debug signer changed')
    return record,{**assets,a.PROVENANCE:{'id':pid,**meta}}

def candidate_binding(record,assets):
    return {'version':record['version'],'tag':record['tag'],'release_id':record['release_id'],'run_id':record['run_id'],'run_attempt':record['run_attempt'],'public_revision':record['public_revision'],'private_revision':record['private_revision'],'debug_signer_sha256':record['debug_signer_sha256'],'provenance':assets[a.PROVENANCE],'unsigned':assets[a.UNSIGNED],'debug':assets[a.DEBUG]}

def own_tag():return f"mr2-stable-android-review-{a.ident('GITHUB_RUN_ID')}-{a.ident('GITHUB_RUN_ATTEMPT')}"
def own_release(rid):
    r=a.api('GET',f'/releases/{rid}')
    req(r.get('id')==rid and r.get('tag_name')==own_tag() and r.get('target_commitish')==a.env('GITHUB_SHA') and r.get('draft') is True and r.get('prerelease') is True,'Unexpected visual draft identity')
    return r

def stage(d,shots):
    stage_scope();record,assets=original(d,False)
    req(a.check_png(shots/a.LIGHT)==a.check_png(shots/a.DARK),'Visual pair dimensions mismatch')
    req(a.item_meta(shots/a.LIGHT,a.LIGHT)['sha256']!=a.item_meta(shots/a.DARK,a.DARK)['sha256'],'Visual pair identical')
    for page in range(1,101):
        rows=a.api('GET',f'/releases?per_page=100&page={page}')
        req(not any(x['tag_name']==own_tag() for x in rows),'Duplicate visual review')
        if len(rows)<100:break
    else:raise a.Refusal('Release inventory incomplete')
    a.api('GET','/git/ref/tags/'+own_tag(),status=404)
    r=a.api('POST','/releases',{'tag_name':own_tag(),'target_commitish':a.env('GITHUB_SHA'),'name':'MiniRoute 2.0 Android supplemental visual review','body':'Owner-only recapture of exact prior fixture-tested APK. No APK, no signing, no public promotion.','draft':True,'prerelease':True,'make_latest':'false'},201)
    rid=r['id'];req(not own_release(rid)['assets'],'Review draft not empty')
    images={}
    for n in (a.LIGHT,a.DARK):
        aid,m=a.upload(rid,shots/n,n,verify_release=own_release);images[n]={'id':aid,**m}
    proof={'schema':1,'candidate':candidate_binding(record,assets),'workflow':WORKFLOW,'visual_tag':own_tag(),'visual_release_id':rid,'run_id':a.ident('GITHUB_RUN_ID'),'run_attempt':a.ident('GITHUB_RUN_ATTEMPT'),'public_revision':a.env('GITHUB_SHA'),'images':images}
    (shots/VISUAL_PROVENANCE).write_bytes(jbytes(proof))
    pid,m=a.upload(rid,shots/VISUAL_PROVENANCE,VISUAL_PROVENANCE,verify_release=own_release)
    r=own_release(rid);req(len(r['assets'])==3 and {x['name'] for x in r['assets']}==VISUAL_FILES,'Review draft inventory mismatch')
    a.latest();print(f"Unpublished supplemental Android visual draft id={rid} run={proof['run_id']} attempt={proof['run_attempt']} public={proof['public_revision']} provenance_id={pid} size={m['size']} sha256={m['sha256']}")

def reviewed_run():
    rid=a.ident('MR_VISUAL_RUN_ID');attempt=a.ident('MR_VISUAL_ATTEMPT');public=a.env('MR_VISUAL_PUBLIC_SHA')
    req(re.fullmatch('[0-9a-f]{40}',public) is not None,'Missing visual revision')
    run=a.api('GET',f'/actions/runs/{rid}')
    req(run.get('id')==rid and run.get('run_attempt')==attempt and run.get('status')=='completed' and run.get('conclusion')=='success' and run.get('event')=='workflow_dispatch' and run.get('head_branch')=='main' and run.get('head_sha')==public and run.get('path')==WORKFLOW and (run.get('head_repository') or {}).get('full_name')==a.REPO and (run.get('repository') or {}).get('full_name')==a.REPO,'Supplemental visual run mismatch')
    jobs=a.api('GET',f'/actions/runs/{rid}/attempts/{attempt}/jobs?per_page=100')
    req(jobs.get('total_count')==1 and len(jobs.get('jobs',[]))==1,'Visual job inventory mismatch')
    j=jobs['jobs'][0];req(j.get('name')==JOB and j.get('status')=='completed' and j.get('conclusion')=='success','Visual job failed')
    rows=j.get('steps',[])
    for n in VISUAL_STEPS:
        matches=[s for s in rows if s.get('name')==n]
        req(len(matches)==1 and matches[0].get('status')=='completed' and matches[0].get('conclusion')=='success','Supplemental visual gate missing or failed')
    req([s.get('name') for s in rows if s.get('name') in VISUAL_STEPS]==list(VISUAL_STEPS),'Visual gate order changed')
    return rid,attempt,public

def verify_reviewed_record(p,record,assets,run_id,attempt,public,rid):
    req(set(p)=={'schema','candidate','workflow','visual_tag','visual_release_id','run_id','run_attempt','public_revision','images'},'Unknown visual provenance fields')
    expected={'schema':1,'candidate':candidate_binding(record,assets),'workflow':WORKFLOW,'visual_tag':f'mr2-stable-android-review-{run_id}-{attempt}','visual_release_id':rid,'run_id':run_id,'run_attempt':attempt,'public_revision':public}
    req({k:p[k] for k in expected}==expected,'Supplemental review not bound to exact fixture-tested APK')
    req(set(p['images'])=={a.LIGHT,a.DARK},'Supplemental image inventory mismatch')
    for n,m in p['images'].items():
        req(set(m)=={'id','name','size','sha256'} and type(m['id']) is int and m['id']>0 and m['name']==n and type(m['size']) is int and 0<m['size']<=a.CAPS[n] and a.HEX.fullmatch(m['sha256']) is not None,'Invalid supplemental PNG metadata')

def verify_reviewed_visual(d,record,assets):
    run_id,attempt,public=reviewed_run()
    rid=a.ident('MR_VISUAL_RELEASE_ID')
    def reader(identity):
        r=a.api('GET',f'/releases/{identity}')
        req(r.get('id')==rid and r.get('tag_name')==f'mr2-stable-android-review-{run_id}-{attempt}' and r.get('target_commitish')==public and r.get('draft') is True and r.get('prerelease') is True,'Wrong owner-only visual draft')
        req(len(r['assets'])==3 and {x['name'] for x in r['assets']}==VISUAL_FILES,'Supplemental review inventory changed')
        return r
    meta=a.expected(VISUAL_PROVENANCE,'MR_VISUAL_PROVENANCE');pid=a.ident('MR_VISUAL_PROVENANCE_ID')
    a.download(rid,pid,meta,d/VISUAL_PROVENANCE,verify_release=reader)
    p=json.loads((d/VISUAL_PROVENANCE).read_bytes())
    verify_reviewed_record(p,record,assets,run_id,attempt,public,rid)
    for n,m in p['images'].items():
        pin='MR_VISUAL_LIGHT_SHA' if n==a.LIGHT else 'MR_VISUAL_DARK_SHA'
        req(m['sha256']==a.env(pin),'Supplemental root image digest mismatch')
        a.download(rid,m['id'],m,d/n,verify_release=reader)
    req(a.check_png(d/a.LIGHT)==a.check_png(d/a.DARK) and p['images'][a.LIGHT]['sha256']!=p['images'][a.DARK]['sha256'],'Supplemental screenshot pair mismatch')
    return p

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('op',choices=['prepare','stage'])
    parser.add_argument('candidate',type=Path);parser.add_argument('--shots',type=Path)
    opt=parser.parse_args();stage_scope()
    if opt.op=='prepare':
        opt.candidate.mkdir(mode=0o700,parents=True,exist_ok=False)
        original(opt.candidate,True)
        print('Exact original fixture-tested APK payload and temporary signer verified.')
    else:
        req(opt.shots is not None,'Missing screenshot pair');stage(opt.candidate,opt.shots)
if __name__=='__main__':
    try:main()
    except a.Refusal as e:print('Visual review refused:',e);raise SystemExit(1)
    except Exception as e:print('Visual-only review failed:',type(e).__name__);raise SystemExit(1)
