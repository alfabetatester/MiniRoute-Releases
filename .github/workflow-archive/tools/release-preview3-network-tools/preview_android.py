#!/usr/bin/env python3
"""Explicit 2.x preview-only staging/publisher. No API actions at import.
Only invoke within reviewed, manually dispatched release workflow.
"""
import argparse, base64, hashlib, http.client, json, os, re, shutil, ssl, subprocess, tempfile, urllib.parse, zipfile
from pathlib import Path, PurePosixPath

REPO='alfabetatester/MiniRoute-Releases'
VERSION='2.0.0-preview.3'
CODE='20003'
PREVIOUS_CODE=20002
EXPECTED_STABLE_ID=497306595
PREVIOUS_TAG='mr2-preview-v2.0.0-preview.2-51895461428-1'
PREVIOUS_APK='MiniRoute-Android-v2.0.0-preview.2.apk'
PREVIOUS_SHA='5589cbc4bc58924e1f27a2d569b0dba230703e04e50540ecb02d06bc11beb2c3'
PREVIOUS_SIZE=53996211
PACKAGE='org.miniroute.quiche'
CERT='fc720789ba27cd8dfb13010bd5e8b14408b15302d0d1f22599421c9f14cc335d'
UNSIGNED='candidate-android-unsigned.apk'
APK=f'MiniRoute-Android-v{VERSION}.apk'
MANIFEST='preview-manifest.json'; SIG='preview-manifest.sig'; SUMS='SHA256SUMS'; CERTFILE='SIGNING_CERTIFICATE_SHA256.txt'
PUB_PEM=b'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA6AIMbFJrDrmuRxFQ2eQH7o/64pDU07bVkqrKxO34ff4=\n-----END PUBLIC KEY-----\n'
DOMAIN=b'MiniRoute/update/preview/2\0'
CAPS={UNSIGNED:128<<20,APK:128<<20,MANIFEST:32768,SIG:64,SUMS:4096,CERTFILE:65}
FINAL={APK,MANIFEST,SIG,SUMS,CERTFILE}
HEX=re.compile(r'[0-9a-f]{64}\Z')

class Refusal(ValueError): pass

def req(condition, message='Preview verification refused'):
    if not condition: raise Refusal(message)

def env(name):
    v=os.environ.get(name,''); req(bool(v),f'Missing required setting {name}'); return v

def ident(name):
    v=env(name); req(re.fullmatch(r'[1-9][0-9]{0,20}',v) is not None, f'Invalid {name}'); return int(v)

def tag():return f'mr2-preview-v{VERSION}-{ident("GITHUB_RUN_ID")}-{ident("GITHUB_RUN_ATTEMPT")}'

def scope():
    req(env('GITHUB_REPOSITORY')==REPO and env('GITHUB_REF')=='refs/heads/main' and env('GITHUB_EVENT_NAME')=='workflow_dispatch','Wrong release workflow scope')
    req(re.fullmatch(r'[0-9a-f]{40}',env('GITHUB_SHA')) is not None,'Invalid workflow commit')
    req(re.fullmatch(r'[0-9a-f]{40}',env('MR_APPROVED_PRIVATE_SHA')) is not None,'Missing reviewed immutable private commit')
    req(int(CODE)>PREVIOUS_CODE,'Version code must upgrade preview.2')
    req(env('GITHUB_WORKFLOW_REF')==REPO+'/.github/workflows/quiche-preview3-network-release.yml@refs/heads/main' and env('GITHUB_WORKFLOW_SHA')==env('GITHUB_SHA'),'Wrong workflow file or revision')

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
    r=api('GET',f'/releases/{rid}');req(r['id']==rid and r['tag_name']==tag() and r['target_commitish']==env('GITHUB_SHA') and r['draft']==draft and r['prerelease'] is True,'Unexpected release identity/state')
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

def check_apk(path,signed=False):
    t=android_tools();badging=cmd([t/'aapt2','dump','badging',path]).decode('utf-8','replace')
    req(re.search(r"^package: name='"+re.escape(PACKAGE)+r"' versionCode='"+CODE+r"' versionName='"+re.escape(VERSION)+r"'(?:\s|$)",badging,re.M) is not None,'APK package/version mismatch')
    req('application-debuggable' not in badging,'Debuggable distribution rejected')
    cmd([t/'zipalign','-c','-P','16','4',path]);payload=zip_entries(path)
    if signed:
        cert=cmd([t/'apksigner','verify','--verbose','--print-certs',path]).decode('utf-8','replace');hashes=re.findall(r'^Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-fA-F]{64})$',cert,re.M);req([h.lower() for h in hashes]==[CERT],'Unexpected APK signer')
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
    req(r.get('tag_name')==PREVIOUS_TAG and r.get('prerelease') is True and r.get('draft') is False,'Previous Android preview identity mismatch')
    a={x['name']:x for x in r.get('assets',[])}
    req(a.get(PREVIOUS_APK,{}).get('digest')=='sha256:'+PREVIOUS_SHA and a.get(PREVIOUS_APK,{}).get('size')==PREVIOUS_SIZE,'Previous APK fingerprint changed')
    req(a.get(CERTFILE,{}).get('digest')=='sha256:'+hashlib.sha256((CERT+'\n').encode()).hexdigest(),'Previous APK signer fingerprint record changed')

def create():
    scope();check_previous_release();old=latest();
    for page in range(1,101):
        rows=api('GET',f'/releases?per_page=100&page={page}');req(not any(x['tag_name']==tag() for x in rows),'Duplicate draft/tag');
        if len(rows)<100:break
    else:raise ValueError('Unable to verify unique preview tag')
    # Refuse pre-existing tag even if it has no release record.
    api('GET',f'/git/ref/tags/{tag()}',status=404)
    r=api('POST','/releases',{'tag_name':tag(),'target_commitish':env('GITHUB_SHA'),'name':f'MiniRoute {VERSION}','body':'Preview staging only. Do not publish manually before all tests and signing checks pass.','draft':True,'prerelease':True,'make_latest':'false'},201);rid=r['id'];release(rid);req(latest()==old,'Latest changed unexpectedly');output(release_id=rid,latest_id=old,tag=tag());print('Private unique preview draft verified.')

def stage(path,debug):
    scope();rid=ident('DRAFT_ID')
    req(debug is not None,'Missing tested debug-signed APK');verify=cmd([android_tools()/'apksigner','verify','--verbose','--print-certs',debug]).decode('utf-8','replace');hashes=re.findall(r'^Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-fA-F]{64})$',verify,re.M);req(len(hashes)==1 and hashes[0].lower()!=CERT,'Expected isolated temporary debug signer');req(check_apk(path,False)==zip_entries(debug),'Unsigned APK differs from tested payload')
    aid,m=upload(rid,path,UNSIGNED);output(asset_id=aid,sha=m['sha256'],size=m['size']);print('Exact verified Android candidate staged privately.')

def sign():
    scope();rid=ident('DRAFT_ID');a=expected(UNSIGNED,'ANDROID');r=release(rid);req(len(r['assets'])==1 and {x['name'] for x in r['assets']}=={UNSIGNED},'Unexpected draft inventory');by_id(r,ident('ANDROID_ID'),a)
    with tempfile.TemporaryDirectory() as d:
        d=Path(d);download(rid,ident('ANDROID_ID'),a,d/UNSIGNED);sign_apk(d/UNSIGNED,d/APK);m=item_meta(d/APK,APK)
        payload={'schema':1,'channel':'preview','version':VERSION,'tag':tag(),'run_id':ident('GITHUB_RUN_ID'),'public_revision':env('GITHUB_SHA'),'android':{**m,'package':PACKAGE,'version_code':int(CODE),'signer_sha256':CERT}}
        (d/MANIFEST).write_bytes(json.dumps(payload,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()+b'\n');sign_manifest(d/MANIFEST,d/SIG)
        (d/SUMS).write_text(f"{m['sha256']}  {APK}\n",encoding='ascii');(d/CERTFILE).write_text(CERT+'\n',encoding='ascii')
        o={}
        for n,prefix in [(APK,'apk'),(MANIFEST,'manifest'),(SIG,'sig'),(SUMS,'sums'),(CERTFILE,'cert')]:
            aid,meta=upload(rid,d/n,n);o.update({prefix+'_id':aid,prefix+'_sha':meta['sha256'],prefix+'_size':meta['size']})
        output(**o)
    print('Preview APK signer and payload verified; detached preview manifest signed. Not published.')

def publish():
    scope();check_previous_release();rid=ident('DRAFT_ID');old=ident('LATEST_ID');req(latest()==old,'Latest changed; refusing publication');r=release(rid);req(len(r['assets'])==6 and {x['name'] for x in r['assets']}==FINAL|{UNSIGNED},'Unexpected final draft inventory')
    mapping=[(UNSIGNED,'ANDROID'),(APK,'APK'),(MANIFEST,'MANIFEST'),(SIG,'SIG'),(SUMS,'SUMS'),(CERTFILE,'CERT')]
    for n,prefix in mapping:by_id(r,ident(prefix+'_ID'),expected(n,prefix))
    # Re-download exact manifest and signature, verify domain and final binary metadata.
    with tempfile.TemporaryDirectory() as d:
        d=Path(d)
        for n,prefix in [(MANIFEST,'MANIFEST'),(SIG,'SIG'),(SUMS,'SUMS'),(CERTFILE,'CERT')]:download(rid,ident(prefix+'_ID'),expected(n,prefix),d/n)
        m=json.loads((d/MANIFEST).read_bytes());expected_a={**expected(APK,'APK'),'package':PACKAGE,'version_code':int(CODE),'signer_sha256':CERT}
        req(m=={'schema':1,'channel':'preview','version':VERSION,'tag':tag(),'run_id':ident('GITHUB_RUN_ID'),'public_revision':env('GITHUB_SHA'),'android':expected_a},'Preview manifest mismatch')
        (d/'pub').write_bytes(PUB_PEM);(d/'msg').write_bytes(DOMAIN+(d/MANIFEST).read_bytes());cmd(['openssl','pkeyutl','-verify','-rawin','-pubin','-inkey',d/'pub','-in',d/'msg','-sigfile',d/SIG]);req((d/SUMS).read_text()==f"{expected_a['sha256']}  {APK}\n" and (d/CERTFILE).read_text()==CERT+'\n','Public checksums mismatch')
    # Delete only the authenticated unsigned staging asset from this exact draft.
    r=release(rid);aid=ident('ANDROID_ID');by_id(r,aid,expected(UNSIGNED,'ANDROID'));api('DELETE',f'/releases/assets/{aid}',status=204)
    r=release(rid);req(len(r['assets'])==5 and {x['name'] for x in r['assets']}==FINAL,'Unsigned/extra files remain')
    for n,prefix in mapping[1:]:by_id(r,ident(prefix+'_ID'),expected(n,prefix))
    req(latest()==old,'Latest changed; draft retained')
    notes='Предварительная версия только для Android. Доработана диагностика и сетевое подключение. Проверены обе архитектуры APK и переключение транспорта в изолированной сети; работа у конкретного оператора требует проверки. Установите APK поверх 2.0.0-preview.2, не удаляя приложение и не очищая данные, чтобы сохранить индивидуальный профиль. Интерфейс предыдущей предварительной версии сохранён. Windows и старые релизы не изменены; стабильный релиз без изменений.'
    api('PATCH',f'/releases/{rid}',{'draft':False,'prerelease':True,'make_latest':'false','body':notes});r=release(rid,draft=False);req(latest()==old and len(r['assets'])==5 and {x['name'] for x in r['assets']}==FINAL,'Published metadata mismatch')
    for n,prefix in mapping[1:]:by_id(r,ident(prefix+'_ID'),expected(n,prefix))
    check_previous_release();print(f'Verified prerelease published: https://github.com/{REPO}/releases/tag/{tag()}')

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='operation',required=True)
    for name in ('create','sign','publish'):sub.add_parser(name)
    s=sub.add_parser('stage');s.add_argument('path',type=Path);s.add_argument('--debug',type=Path,required=True)
    a=p.parse_args()
    try:
        if a.operation=='create':create()
        elif a.operation=='stage':stage(a.path,a.debug)
        elif a.operation=='sign':sign()
        elif a.operation=='publish':publish()
    except Refusal as e:
        print('Preview gate refused:',str(e));raise SystemExit(1)
    except Exception as e:
        # Never reveal HTTP headers/body, private paths, candidate metadata or key data.
        print('Preview operation failed; no automatic recovery/publish attempted.', type(e).__name__);raise SystemExit(1)
if __name__=='__main__':main()

