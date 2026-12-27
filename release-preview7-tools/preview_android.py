#!/usr/bin/env python3
"""Explicit 2.x preview-only staging/publisher. No API actions at import.
Only invoke within reviewed, manually dispatched release workflow.
"""
import argparse, base64, hashlib, http.client, json, os, re, shutil, ssl, struct, subprocess, tempfile, urllib.parse, zipfile, zlib
from pathlib import Path, PurePosixPath

REPO='alfabetatester/MiniRoute-Releases'
VERSION='2.0.0-preview.7'
CODE='20007'
PREVIOUS_CODE=20006
PREVIOUS_ID=498343215
EXPECTED_STABLE_ID=497306595
PREVIOUS_TAG='mr2-preview-v2.0.0-preview.6-51939434354-1'
PREVIOUS_APK='MiniRoute-Android-v2.0.0-preview.6.apk'
PREVIOUS_SHA='f9b833ca5393b7b52a8828309a8290bc6e58eec06cae525d303a269db59f6429'
PREVIOUS_SIZE=54061747
PACKAGE='org.miniroute.quiche'
CERT='fc720789ba27cd8dfb13010bd5e8b14408b15302d0d1f22599421c9f14cc335d'
UNSIGNED='candidate-android-unsigned.apk'
DEBUG='tested-debug.apk'; LIGHT='android-light.png'; DARK='android-dark.png'; PROVENANCE='stage-provenance.json'
STAGE_WORKFLOW='.github/workflows/quiche-preview7-android-stage.yml'
PROMOTE_WORKFLOW='.github/workflows/quiche-preview7-android-promote.yml'
STAGE_JOB='android-stage'
REQUIRED_STEPS=('Require immutable private source pin','Checkout reviewed public release tooling','Checkout pinned private implementation','Require reviewed preview package and private source','Install pinned Rust toolchain','Provision Android SDK and native toolchain','Require isolated namespace capability','Build, debug-sign, and offline checks','Required isolated native visual smoke','Required isolated production H3 TUN fixture','Required isolated H3-to-H2 fallback fixture','Required isolated enrolled alternate H3 fixture','Required isolated enrolled IPv4-to-IPv6 H3 runtime fixture','Required isolated enrolled IPv4-to-IPv6 H2 and opt-in pre-consent refresh fixture','Fail closed unless ALL SIX independent visual and runtime gates passed','Preserve exact fixture-tested payload and screenshots','Stage exact checked candidate and screenshots; no publication')
APK=f'MiniRoute-Android-v{VERSION}.apk'
MANIFEST='preview-manifest.json'; SIG='preview-manifest.sig'; SUMS='SHA256SUMS'; CERTFILE='SIGNING_CERTIFICATE_SHA256.txt'
PUB_PEM=b'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA6AIMbFJrDrmuRxFQ2eQH7o/64pDU07bVkqrKxO34ff4=\n-----END PUBLIC KEY-----\n'
DOMAIN=b'MiniRoute/update/preview/2\0'
CAPS={UNSIGNED:128<<20,DEBUG:128<<20,LIGHT:16<<20,DARK:16<<20,PROVENANCE:32768,APK:128<<20,MANIFEST:32768,SIG:64,SUMS:4096,CERTFILE:65}
STAGED={UNSIGNED,DEBUG,LIGHT,DARK,PROVENANCE}
FINAL={APK,MANIFEST,SIG,SUMS,CERTFILE}
HEX=re.compile(r'[0-9a-f]{64}\Z')

class Refusal(ValueError): pass

def req(condition, message='Preview verification refused'):
    if not condition: raise Refusal(message)

def env(name):
    v=os.environ.get(name,''); req(bool(v),f'Missing required setting {name}'); return v

def ident(name):
    v=env(name); req(re.fullmatch(r'[1-9][0-9]{0,20}',v) is not None, f'Invalid {name}'); return int(v)

def promoting():return os.environ.get('MR_PROMOTION')=='1'
def stage_run():return ident('MR_REVIEWED_RUN_ID') if promoting() else ident('GITHUB_RUN_ID')
def stage_attempt():return ident('MR_REVIEWED_ATTEMPT') if promoting() else ident('GITHUB_RUN_ATTEMPT')
def stage_revision():return env('MR_REVIEWED_PUBLIC_SHA') if promoting() else env('GITHUB_SHA')
def tag():return f'mr2-preview-v{VERSION}-{stage_run()}-{stage_attempt()}'

def scope():
    req(env('GITHUB_REPOSITORY')==REPO and env('GITHUB_REF')=='refs/heads/main' and env('GITHUB_EVENT_NAME')=='workflow_dispatch','Wrong release workflow scope')
    req(re.fullmatch(r'[0-9a-f]{40}',env('GITHUB_SHA')) is not None,'Invalid workflow commit')
    req(re.fullmatch(r'[0-9a-f]{40}',env('MR_APPROVED_PRIVATE_SHA')) is not None,'Missing reviewed immutable private commit')
    req(int(CODE)>PREVIOUS_CODE,'Version code must upgrade preview.6')
    expected_file=PROMOTE_WORKFLOW if promoting() else STAGE_WORKFLOW
    req(env('GITHUB_WORKFLOW_REF')==REPO+'/'+expected_file+'@refs/heads/main' and env('GITHUB_WORKFLOW_SHA')==env('GITHUB_SHA'),'Wrong workflow file, revision or branch')
    if promoting():
        req(re.fullmatch(r'[0-9a-f]{40}',stage_revision()) is not None,'Missing reviewed stage revision')
        req(env('MR_REVIEWED_PRIVATE_SHA')==env('MR_APPROVED_PRIVATE_SHA'),'Reviewed private revision mismatch')

def output(**values):
    with open(env('GITHUB_OUTPUT'),'a',encoding='utf-8') as f:
        for k,v in values.items():
            v=str(v);req(re.fullmatch(r'[A-Za-z0-9_.-]+',v) is not None,'Invalid job output');f.write(f'{k}={v}\n')

def connection(host):
    req(host in {'api.github.com','uploads.github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'},'Unapproved GitHub origin')
    return http.client.HTTPSConnection(host,443,timeout=60,context=ssl.create_default_context())

def request(host, method, path, *, token=False, body=None, headers=None):
    req(path.startswith('/') and '\r' not in path and '\n' not in path,'Invalid API path')
    h={'User-Agent':'MiniRoute-preview-release/2','Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'}
    if token:
        req(host in {'api.github.com','uploads.github.com'},'Token may not cross asset redirect')
        h['Authorization']='Bearer '+env('GH_TOKEN')
    h.update(headers or {})
    c=connection(host)
    try:c.request(method,path,body=body,headers=h);return c,c.getresponse()
    except BaseException:c.close();raise

def api(method,path,data=None,status=200):
    b=None if data is None else json.dumps(data,separators=(',',':')).encode()
    c,r=request('api.github.com',method,'/repos/'+REPO+path,token=True,body=b,headers={'Content-Type':'application/json'} if b is not None else {})
    try:
        req(r.status==status,f'GitHub API status {r.status} (expected {status})'); raw=r.read((4<<20)+1);req(len(raw)<=4<<20,'Oversize API response')
        return json.loads(raw) if raw else None
    finally:c.close()

def release(rid,*,draft=True):
    r=api('GET',f'/releases/{rid}');req(r['id']==rid and r['tag_name']==tag() and r['target_commitish']==stage_revision() and r['draft']==draft and r['prerelease'] is True,'Unexpected release identity/state')
    return r

def latest():
    r=api('GET','/releases/latest');req(r.get('id')==EXPECTED_STABLE_ID and r.get('tag_name')=='v1.39' and r.get('draft') is False and r.get('prerelease') is False,'Stable v1.39 Latest changed; refusing publication');return r['id']

def item_meta(path,name):
    req(name in CAPS and path.name==name and path.is_file() and not path.is_symlink(),'Unexpected asset path/name')
    size=path.stat().st_size;req(0<size<=CAPS[name],'Asset outside size limits')
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1<<20),b''):h.update(chunk)
    return {'name':name,'size':size,'sha256':h.hexdigest()}

def expected(name,prefix):
    h=env(prefix+'_SHA');req(HEX.fullmatch(h) is not None,'Invalid asset SHA');s=ident(prefix+'_SIZE');req(s<=CAPS[name],'Asset exceeds bound');return {'name':name,'size':s,'sha256':h}

def matches(asset,meta):
    req(asset.get('name')==meta['name'] and asset.get('state')=='uploaded' and asset.get('size')==meta['size'] and asset.get('digest')=='sha256:'+meta['sha256'],'Asset metadata mismatch')

def by_id(r,aid,meta):
    a=[a for a in r['assets'] if a['id']==aid];req(len(a)==1,'Unknown draft asset ID');matches(a[0],meta);return a[0]

def upload(rid,path,name):
    meta=item_meta(path,name);r=release(rid);req(not any(a['name']==name for a in r['assets']),'Asset already exists; no overwrite')
    p='/repos/'+REPO+f'/releases/{rid}/assets?'+urllib.parse.urlencode({'name':name})
    with path.open('rb') as f:
        c,rsp=request('uploads.github.com','POST',p,token=True,body=f,headers={'Content-Type':'application/octet-stream','Content-Length':str(meta['size'])})
        try:
            req(rsp.status==201,f'Upload status {rsp.status}');raw=rsp.read((1<<20)+1);req(len(raw)<=1<<20,'Oversize upload metadata');a=json.loads(raw);matches(a,meta)
        finally:c.close()
    by_id(release(rid),a['id'],meta);return a['id'],meta

def download(rid,aid,meta,dest):
    by_id(release(rid),aid,meta)
    url=urllib.parse.urlsplit('https://api.github.com/repos/'+REPO+f'/releases/assets/{aid}')
    tmp=dest.with_name(dest.name+'.part');req(not dest.exists() and not tmp.exists(),'Refusing overwrite')
    try:
        for hop in range(3):
            req(url.scheme=='https' and url.hostname in {'api.github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'} and url.port in (None,443) and url.username is None and url.password is None and not url.fragment,'Invalid release redirect')
            if hop: req(url.hostname!='api.github.com','Unexpected redirect to API')
            c,r=request(url.hostname,'GET',url.path+('?' + url.query if url.query else ''),token=hop==0,headers={'Accept':'application/octet-stream'})
            try:
                if r.status in (301,302,303,307,308):
                    url=urllib.parse.urlsplit(r.getheader('Location',''));continue
                req(r.status==200,'Download status refused')
                clen=r.getheader('Content-Length');req(clen is None or int(clen)==meta['size'],'Download length mismatch')
                count=0;h=hashlib.sha256()
                with tmp.open('xb') as f:
                    while True:
                        chunk=r.read(65536)
                        if not chunk:break
                        count+=len(chunk);req(count<=meta['size'],'Oversize download');h.update(chunk);f.write(chunk)
                    f.flush();os.fsync(f.fileno())
                req(count==meta['size'] and h.hexdigest()==meta['sha256'],'Download integrity mismatch');tmp.rename(dest);return
            finally:c.close()
        raise ValueError('Too many release redirects')
    finally:tmp.unlink(missing_ok=True)

def cmd(args,*,env_extra=None,timeout=120):
    en=os.environ.copy();en.update(env_extra or {});p=subprocess.run([str(x) for x in args],capture_output=True,env=en,timeout=timeout)
    req(p.returncode==0,'Required tool verification failed');return p.stdout

def android_tools():return Path(env('ANDROID_HOME'))/'build-tools'/'35.0.0'

def zip_entries(path):
    with zipfile.ZipFile(path) as z:
        infos=z.infolist();req(0<len(infos)<=10000 and len({i.filename for i in infos})==len(infos),'Duplicate or excessive archive entries')
        total=0;payload={}
        for i in infos:
            n=i.filename;p=PurePosixPath(n)
            req(not p.is_absolute() and '\\' not in n and all(s not in ('','.','..') for s in n.split('/')) and not i.is_dir() and not i.flag_bits&1 and ((i.external_attr>>16)&0o170000) != 0o120000,'Unsafe archive entry')
            total+=i.file_size;req(total<=512<<20 and i.file_size<=256<<20,'Expanded archive exceeds bounds')
            req(not re.search(r'(?i)\.(pdb|jks|keystore|pem|key|log|rs|kt|java|cpp|h|c|py|ps1|sh|cs|map)$',n),'Unexpected debug/source/key file')
            req(not re.search(r'(?i)(fixture[-_]?profile|fixturetest|fixtureprobe|self-test-result|private-prototype|debug\.jks)',n),'Unexpected test/private artifact')
            if n.startswith(('licenses/','assets/licenses/')):
                req(not n.lower().endswith('.json') or n.endswith('/cargo-licenses.json'),'Unexpected license-directory JSON')
            signature=bool(re.fullmatch(r'META-INF/(?:MANIFEST\.MF|[A-Za-z0-9_-]+\.(?:SF|RSA|DSA|EC))',n,re.I))
            allowed=signature or n in {'AndroidManifest.xml','resources.arsc','classes.dex'} or n.startswith(('res/','assets/licenses/')) or bool(re.fullmatch(r'lib/(arm64-v8a|x86_64)/(libminiroute_android|libc\+\+_shared)\.so',n))
            req(allowed,'Unexpected APK payload entry')
            if signature:continue
            h=hashlib.sha256()
            with z.open(i) as f:
                for chunk in iter(lambda:f.read(65536),b''):h.update(chunk)
            payload[n]=(i.file_size,h.hexdigest())
        req({'AndroidManifest.xml','classes.dex','resources.arsc','lib/arm64-v8a/libminiroute_android.so','lib/x86_64/libminiroute_android.so','assets/licenses/OISD-LICENSE.txt','assets/licenses/OISD-NOTICE.md'}<=payload.keys(),'APK missing required entries')
        return payload

def check_apk(path,signed=False,signer=CERT):
    t=android_tools();badging=cmd([t/'aapt2','dump','badging',path]).decode('utf-8','replace')
    req(re.search(r"^package: name='"+re.escape(PACKAGE)+r"' versionCode='"+CODE+r"' versionName='"+re.escape(VERSION)+r"'(?:\s|$)",badging,re.M) is not None,'APK package/version mismatch')
    req('application-debuggable' not in badging,'Debuggable distribution rejected')
    cmd([t/'zipalign','-c','-P','16','4',path]);payload=zip_entries(path)
    if signed:
        cert=cmd([t/'apksigner','verify','--verbose','--print-certs',path]).decode('utf-8','replace');hashes=re.findall(r'^Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-fA-F]{64})$',cert,re.M);req([h.lower() for h in hashes]==[signer],'Unexpected APK signer')
    else:
        p=subprocess.run([str(t/'apksigner'),'verify',str(path)],capture_output=True,timeout=60);req(p.returncode!=0,'Candidate unexpectedly signed')
    return payload

def sign_apk(src,out):
    original=check_apk(src,False)
    with tempfile.TemporaryDirectory() as d:
        key=Path(d)/'signing.jks';key.write_bytes(base64.b64decode(env('MINIROUTE_BETA_KEYSTORE_B64'),validate=False));key.chmod(0o600)
        cmd([android_tools()/'apksigner','sign','--ks',key,'--ks-key-alias',env('MINIROUTE_BETA_KEY_ALIAS'),'--ks-pass','env:MINIROUTE_BETA_STORE_PASSWORD','--key-pass','env:MINIROUTE_BETA_KEY_PASSWORD','--out',out,src])
    req(check_apk(out,True)==original,'Signed APK payload changed')

def sign_manifest(path,sig):
    with tempfile.TemporaryDirectory() as d:
        d=Path(d);key=d/'signing.pem';pub=d/'public.pem';msg=d/'msg';v=env('MINIROUTE_RULES_SIGNING_KEY');key.write_bytes(v.encode() if '-----BEGIN PRIVATE KEY-----' in v else base64.b64decode(v));key.chmod(0o600);pub.write_bytes(PUB_PEM);msg.write_bytes(DOMAIN+path.read_bytes())
        cmd(['openssl','pkeyutl','-sign','-rawin','-inkey',key,'-in',msg,'-out',sig]);req(sig.stat().st_size==64,'Unexpected signature length');cmd(['openssl','pkeyutl','-verify','-rawin','-pubin','-inkey',pub,'-in',msg,'-sigfile',sig])

def check_previous_release():
    r=api('GET','/releases/tags/'+PREVIOUS_TAG)
    req(r.get('id')==PREVIOUS_ID and r.get('tag_name')==PREVIOUS_TAG and r.get('prerelease') is True and r.get('draft') is False,'Previous Android preview identity mismatch')
    a={x['name']:x for x in r.get('assets',[])}
    req(a.get(PREVIOUS_APK,{}).get('digest')=='sha256:'+PREVIOUS_SHA and a.get(PREVIOUS_APK,{}).get('size')==PREVIOUS_SIZE,'Previous APK fingerprint changed')
    req(a.get(CERTFILE,{}).get('digest')=='sha256:'+hashlib.sha256((CERT+'\n').encode()).hexdigest(),'Previous APK signer fingerprint record changed')

def debug_signer(path):
    cert=cmd([android_tools()/'apksigner','verify','--verbose','--print-certs',path]).decode('utf-8','replace')
    hashes=re.findall(r'^Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-fA-F]{64})$',cert,re.M)
    req(len(hashes)==1 and hashes[0].lower()!=CERT,'Expected isolated temporary debug signer')
    return hashes[0].lower()

def check_png(path):
    # Strictly parse every chunk and CRC; metadata is not interpreted or logged.
    raw=path.read_bytes();req(len(raw)<=CAPS[path.name] and raw.startswith(b'\x89PNG\r\n\x1a\n'),'Invalid screenshot PNG')
    pos=8;ihdr=False;idat=False;done=False;wh=None
    while pos<len(raw):
        req(pos+12<=len(raw),'Truncated PNG chunk')
        size=struct.unpack('>I',raw[pos:pos+4])[0];kind=raw[pos+4:pos+8];end=pos+8+size
        req(end+4<=len(raw),'Invalid PNG chunk length');data=raw[pos+8:end]
        req(zlib.crc32(kind+data)&0xffffffff==struct.unpack('>I',raw[end:end+4])[0],'Invalid PNG CRC')
        if not ihdr:
            req(kind==b'IHDR' and size==13,'Missing PNG header');wh=struct.unpack('>II',data[:8]);req(wh==(1080,1920),'Unexpected screenshot dimensions');ihdr=True
        elif kind==b'IDAT':idat=True
        elif kind==b'IEND':req(size==0 and end+4==len(raw),'Invalid PNG end');done=True
        pos=end+4
    req(ihdr and idat and done,'Incomplete PNG');return wh

def same_candidate(unsigned,debug):
    signer=debug_signer(debug);req(check_apk(unsigned,False)==check_apk(debug,True,signer),'Unsigned APK differs from tested debug payload');return signer

def create():
    scope();req(not promoting(),'Cannot create from promotion');check_previous_release();old=latest()
    for page in range(1,101):
        rows=api('GET',f'/releases?per_page=100&page={page}');req(not any(x['tag_name']==tag() for x in rows),'Duplicate draft/tag')
        if len(rows)<100:break
    else:raise Refusal('Unable to verify unique preview tag')
    api('GET',f'/git/ref/tags/{tag()}',status=404)
    r=api('POST','/releases',{'tag_name':tag(),'target_commitish':stage_revision(),'name':f'MiniRoute {VERSION} (visual review draft)','body':'Private draft for review. Contains temporary debug APK and synthetic screenshots. Do NOT publish manually. Promotion workflow validates exact prior test run, review digests, and removes all temporary assets before publication.','draft':True,'prerelease':True,'make_latest':'false'},201)
    rid=r['id'];release(rid);req(latest()==old,'Latest changed unexpectedly');return rid

def stage(unsigned,debug,light,dark):
    scope();req(not promoting(),'Wrong stage workflow mode');signer=same_candidate(unsigned,debug)
    req(check_png(light)==check_png(dark) and item_meta(light,LIGHT)['sha256']!=item_meta(dark,DARK)['sha256'],'Expected distinct exact dark/light screenshots')
    # Only create a draft after all local gates completed. No release signing secrets in this job.
    rid=create();assets={}
    for n,path in [(UNSIGNED,unsigned),(DEBUG,debug),(LIGHT,light),(DARK,dark)]:
        aid,m=upload(rid,path,n);assets[n]={'id':aid,**m}
    record={'schema':1,'version':VERSION,'tag':tag(),'run_id':stage_run(),'run_attempt':stage_attempt(),
        'public_revision':stage_revision(),'private_revision':env('MR_APPROVED_PRIVATE_SHA'),'workflow':STAGE_WORKFLOW,
        'release_id':rid,'latest_id':EXPECTED_STABLE_ID,'debug_signer_sha256':signer,'required_steps':list(REQUIRED_STEPS),'assets':assets}
    with tempfile.TemporaryDirectory() as d:
        f=Path(d)/PROVENANCE;f.write_bytes(json.dumps(record,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()+b'\n');aid,m=upload(rid,f,PROVENANCE)
    r=release(rid);req(len(r['assets'])==5 and {a['name'] for a in r['assets']}==STAGED and latest()==EXPECTED_STABLE_ID,'Unexpected stage inventory')
    output(release_id=rid,provenance_id=aid,provenance_sha=m['sha256'],provenance_size=m['size'],stage_run_id=stage_run(),stage_attempt=stage_attempt(),stage_public_sha=stage_revision(),stage_private_sha=env('MR_APPROVED_PRIVATE_SHA'))
    # Exact review metadata only, no raw images/credentials/source.
    print(f'Unpublished visual-review draft id={rid} run={stage_run()} attempt={stage_attempt()} public={stage_revision()} private={env("MR_APPROVED_PRIVATE_SHA")} provenance_id={aid} size={m["size"]} sha256={m["sha256"]}')
    print('No release keys accessed, no publication performed.')

def check_stage_run():
    run=api('GET',f'/actions/runs/{stage_run()}')
    req(run.get('id')==stage_run() and run.get('run_attempt')==stage_attempt() and run.get('status')=='completed' and run.get('conclusion')=='success' and run.get('event')=='workflow_dispatch' and run.get('head_branch')=='main' and (run.get('head_repository') or {}).get('full_name')==REPO and (run.get('repository') or {}).get('full_name')==REPO and run.get('head_sha')==stage_revision() and run.get('path')==STAGE_WORKFLOW,'Reviewed stage run identity/conclusion mismatch')
    jobs=api('GET',f'/actions/runs/{stage_run()}/attempts/{stage_attempt()}/jobs?per_page=100')
    req(jobs.get('total_count')==1 and len(jobs.get('jobs',[]))==1,'Unexpected stage job inventory');j=jobs['jobs'][0]
    req(j.get('name')==STAGE_JOB and j.get('status')=='completed' and j.get('conclusion')=='success','Stage job did not pass')
    rows=j.get('steps',[])
    for name in REQUIRED_STEPS:
        ss=[s for s in rows if s.get('name')==name];req(len(ss)==1 and ss[0].get('status')=='completed' and ss[0].get('conclusion')=='success','Required stage gate failed or missing')
    req([s.get('name') for s in rows if s.get('name') in REQUIRED_STEPS]==list(REQUIRED_STEPS),'Required stage gate order mismatch')

def reviewed_record(rid,d):
    req(promoting(),'Promotion requires explicit reviewed pins');scope();check_stage_run();check_previous_release();req(latest()==EXPECTED_STABLE_ID,'Stable release changed')
    meta=expected(PROVENANCE,'MR_REVIEWED_PROVENANCE');pid=ident('MR_REVIEWED_PROVENANCE_ID');r=release(rid)
    req(len(r['assets'])==5 and {a['name'] for a in r['assets']}==STAGED,'Unexpected reviewed draft inventory')
    download(rid,pid,meta,d/PROVENANCE);record=json.loads((d/PROVENANCE).read_bytes());assets=record.get('assets',{})
    req(set(record)=={'schema','version','tag','run_id','run_attempt','public_revision','private_revision','workflow','release_id','latest_id','debug_signer_sha256','required_steps','assets'},'Unexpected provenance fields')
    req({k:record[k] for k in ('schema','version','tag','run_id','run_attempt','public_revision','private_revision','workflow','release_id','latest_id','required_steps')}=={'schema':1,'version':VERSION,'tag':tag(),'run_id':stage_run(),'run_attempt':stage_attempt(),'public_revision':stage_revision(),'private_revision':env('MR_REVIEWED_PRIVATE_SHA'),'workflow':STAGE_WORKFLOW,'release_id':rid,'latest_id':EXPECTED_STABLE_ID,'required_steps':list(REQUIRED_STEPS)},'Reviewed provenance identity mismatch')
    req(set(assets)==STAGED-{PROVENANCE} and HEX.fullmatch(record['debug_signer_sha256']) is not None,'Invalid provenance inventory')
    for n,m in assets.items():
        req(set(m)=={'id','name','size','sha256'} and type(m['id']) is int and m['id']>0 and m['name']==n and type(m['size']) is int and 0<m['size']<=CAPS[n] and HEX.fullmatch(m['sha256']) is not None,'Invalid staged asset metadata')
        download(rid,m['id'],m,d/n)
    req(same_candidate(d/UNSIGNED,d/DEBUG)==record['debug_signer_sha256'],'Tested debug signer changed');req(check_png(d/LIGHT)==check_png(d/DARK) and assets[LIGHT]['sha256']!=assets[DARK]['sha256'],'Screenshot review digest mismatch')
    return record,{**assets,PROVENANCE:{'id':pid,**meta}}

def promote():
    scope();req(promoting(),'Wrong promotion workflow mode');rid=ident('MR_REVIEWED_RELEASE_ID')
    with tempfile.TemporaryDirectory() as td:
        d=Path(td);record,staged=reviewed_record(rid,d)
        sign_apk(d/UNSIGNED,d/APK);m=item_meta(d/APK,APK)
        payload={'schema':1,'channel':'preview','version':VERSION,'tag':tag(),'run_id':stage_run(),'public_revision':stage_revision(),'android':{**m,'package':PACKAGE,'version_code':int(CODE),'signer_sha256':CERT}}
        (d/MANIFEST).write_bytes(json.dumps(payload,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()+b'\n');sign_manifest(d/MANIFEST,d/SIG)
        (d/SUMS).write_text(f"{m['sha256']}  {APK}\n",encoding='ascii');(d/CERTFILE).write_text(CERT+'\n',encoding='ascii')
        final={}
        for n in (APK,MANIFEST,SIG,SUMS,CERTFILE):
            aid,meta=upload(rid,d/n,n);final[n]={'id':aid,**meta}
        r=release(rid);req(len(r['assets'])==10 and {a['name'] for a in r['assets']}==STAGED|FINAL,'Unexpected signed draft inventory')
        for a in (*staged.values(),*final.values()):by_id(r,a['id'],a)
        # Re-download signed assets to fresh paths; verify exact digests and manifest signature.
        checked=d/'check';checked.mkdir()
        for n,a in final.items():download(rid,a['id'],a,checked/n)
        req(check_apk(checked/APK,True)==check_apk(d/UNSIGNED,False),'Signed APK differs from reviewed payload')
        req(json.loads((checked/MANIFEST).read_bytes())==payload,'Manifest mismatch')
        (checked/'pub').write_bytes(PUB_PEM);(checked/'msg').write_bytes(DOMAIN+(checked/MANIFEST).read_bytes());cmd(['openssl','pkeyutl','-verify','-rawin','-pubin','-inkey',checked/'pub','-in',checked/'msg','-sigfile',checked/SIG])
        req((checked/SUMS).read_text()==f"{m['sha256']}  {APK}\n" and (checked/CERTFILE).read_text()==CERT+'\n','Public verification files mismatch')
        check_stage_run();req(latest()==EXPECTED_STABLE_ID,'Stable release changed before cleanup')
        # Delete exactly authenticated staging assets, screenshots included, before any publication.
        for a in staged.values():by_id(release(rid),a['id'],a);api('DELETE',f'/releases/assets/{a["id"]}',status=204)
        r=release(rid);req(len(r['assets'])==5 and {a['name'] for a in r['assets']}==FINAL,'Temporary/debug/screenshots remain in draft')
        for a in final.values():by_id(r,a['id'],a)
        req(latest()==EXPECTED_STABLE_ID,'Stable release changed before publication')
        notes='Предварительная версия для Android. Улучшена совместимость подключения, добавлена поддержка подтверждённых профилем IPv6-адресов и безопасное уточнение параметров сохранённого профиля без новой регистрации. Проверены обе архитектуры APK, светлая и тёмная темы, восстановление соединения и защита трафика в изолированных тестах. Работа в сети конкретного оператора пока не подтверждена. Установите поверх предыдущей версии без удаления данных. Стабильный релиз без изменений.'
        api('PATCH',f'/releases/{rid}',{'draft':False,'prerelease':True,'make_latest':'false','name':f'MiniRoute {VERSION}','body':notes})
        r=release(rid,draft=False);req(latest()==EXPECTED_STABLE_ID and len(r['assets'])==5 and {a['name'] for a in r['assets']}==FINAL,'Published metadata mismatch')
        for a in final.values():by_id(r,a['id'],a)
        check_previous_release();print(f'Verified prerelease published: https://github.com/{REPO}/releases/tag/{tag()}')

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='operation',required=True);sub.add_parser('promote')
    s=sub.add_parser('stage');s.add_argument('unsigned',type=Path);s.add_argument('--debug',type=Path,required=True);s.add_argument('--light',type=Path,required=True);s.add_argument('--dark',type=Path,required=True);a=p.parse_args()
    try:
        if a.operation=='stage':stage(a.unsigned,a.debug,a.light,a.dark)
        elif a.operation=='promote':promote()
    except Refusal as e:
        print('Preview gate refused:',str(e));raise SystemExit(1)
    except Exception as e:
        print('Preview operation failed; no automatic recovery/publish attempted.',type(e).__name__);raise SystemExit(1)
if __name__=='__main__':main()

