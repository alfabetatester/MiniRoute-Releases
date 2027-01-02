#!/usr/bin/env python3
"""Reviewed patch release of MiniRoute 2.0.3. Import is side-effect free.
Stages remain owner-only drafts. The release contains only final verified bytes.
Preserves the reviewed GitHub Latest and legacy rollback asset; advances only the exact prior signed stable index.
"""
import base64, hashlib, json, os, re, ssl, struct, subprocess, tempfile, time, zipfile, stat, zlib
import http.client
from pathlib import Path
import android_candidate as a

TAG="mr2-stable-v2.0.3"
VERSION="2.0.3"
SEQ=4
INDEX="miniroute-v2-stable.json"
INDEX_PATH="updates/"+INDEX
WINDOWS="MiniRoute-Windows-v2.0.3-x64.zip"
WINDOWS_SUMS="SHA256SUMS"
WINDOWS_PROVENANCE="windows-provenance.json"
WINDOWS_DARK="spectra-windows-dark.png"
WINDOWS_LIGHT="spectra-windows-light.png"
WINDOWS_BASE="6025ed811972bd294dbfd8b17d60edeb6940fe58"
WINDOWS_OVERLAY="808b2003568f2ead242164f0aaca532d66f07a82"
WINDOWS_WORKFLOW=".github/workflows/quiche-windows-stable-2-stage.yml"
WINDOWS_STEPS=('Checkout proven Windows engine','Checkout reviewed Windows UI overlay','Require immutable base and approved UI overlay','Prepare pinned Rust toolchain','Native linked H3/H2 tests, signed policy, Wintun and scoped WFP/GUI','Capture real native Spectra window without connecting','Package exact tested stable Windows executable','Stage owner-only Windows draft with provenance','Remove private source and temporary files')
WINDOWS_GATES={'linked_h3_h2','windows_live','scoped_wfp','h2_scoped_transition','wintun_transmit','wintun_receive','isolated_cleanup','ui_dark','ui_light','stable_capability'}
WINTUN_SHA="e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
LEGACY_SHA="fefee48fa5f5b9db747548861ab08cd93fc4e91ccae3895249acac8cd9f2dd6f"
LEGACY_SIZE=70865088
WINDOWS_STAGE={WINDOWS,WINDOWS_SUMS,WINDOWS_PROVENANCE,WINDOWS_DARK,WINDOWS_LIGHT}
FINAL={a.APK,WINDOWS,a.SUMS,a.CERTFILE,INDEX}
CAPS={WINDOWS:256<<20,INDEX:32768,WINDOWS_PROVENANCE:32768,WINDOWS_DARK:16<<20,WINDOWS_LIGHT:16<<20}
a.CAPS.update(CAPS)
req=a.req

def jbytes(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()+b'\n'

def sha(b): return hashlib.sha256(b).hexdigest()

def hexpin(name):
    value=a.env(name);req(a.HEX.fullmatch(value) is not None,'Missing reviewed SHA256');return value

def gitpin(name):
    value=a.env(name);req(re.fullmatch(r'[0-9a-f]{40}',value) is not None,'Missing reviewed git revision');return value

def legacy():
    a.latest()
    r=a.api('GET','/releases/tags/v1.39')
    req(r.get('id')==a.LEGACY_ID and r.get('tag_name')=='v1.39' and r.get('draft') is False and r.get('prerelease') is False,'Legacy rollback release changed')
    assets={x['name']:x for x in r.get('assets',[])}
    a.matches(assets.get('MiniRoute-v1.39.apk',{}),{'name':'MiniRoute-v1.39.apk','size':LEGACY_SIZE,'sha256':LEGACY_SHA})
    a.matches(assets.get(a.CERTFILE,{}),{'name':a.CERTFILE,'size':65,'sha256':sha((a.CERT+'\n').encode())})

PREVIOUS_INDEX_BLOB="45441e39c8c14d4dd84f478122f5255f059ed2d5"
PREVIOUS_INDEX_SHA="2d43f0a473dd335647c3a029be0c032c1ae11849db8c5d7dac346c68f2b2bba8"
def previous_index():
    a.check_previous_release()
    r=a.api('GET','/contents/'+INDEX_PATH+'?ref=main')
    data=base64.b64decode(r['content'])
    req(r.get('sha')==PREVIOUS_INDEX_BLOB and sha(data)==PREVIOUS_INDEX_SHA,'Previous stable index changed; do not overwrite')
    return data

def no_final():
    a.api('GET','/git/ref/tags/'+TAG,status=404)
    for page in range(1,101):
        rows=a.api('GET',f'/releases?per_page=100&page={page}')
        req(isinstance(rows,list) and not any(x.get('tag_name')==TAG for x in rows),'Stable tag or draft already exists; no overwrite')
        if len(rows)<100:return
    raise a.Refusal('Release inventory incomplete')

def review_sha(meta,prefix):
    req(meta['sha256']==hexpin(prefix+'_SHA'),'Native image review digest mismatch')

def windows_run():
    run_id=a.ident('MR_WINDOWS_RUN_ID');attempt=a.ident('MR_WINDOWS_ATTEMPT');public=gitpin('MR_WINDOWS_PUBLIC_SHA')
    x=a.api('GET',f'/actions/runs/{run_id}')
    req(x.get('id')==run_id and x.get('run_attempt')==attempt and x.get('status')=='completed' and x.get('conclusion')=='success' and x.get('event')=='workflow_dispatch' and x.get('head_branch')=='main' and x.get('head_sha')==public and x.get('path')==WINDOWS_WORKFLOW and (x.get('head_repository') or {}).get('full_name')==a.REPO and (x.get('repository') or {}).get('full_name')==a.REPO,'Windows stage identity mismatch')
    jobs=a.api('GET',f'/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100')
    req(jobs.get('total_count')==1 and len(jobs.get('jobs',[]))==1,'Windows job inventory mismatch')
    j=jobs['jobs'][0];req(j.get('name')=='windows-stage' and j.get('status')=='completed' and j.get('conclusion')=='success','Windows stage failed')
    rows=j.get('steps',[])
    for n in WINDOWS_STEPS:
        matches=[s for s in rows if s.get('name')==n]
        req(len(matches)==1 and matches[0].get('status')=='completed' and matches[0].get('conclusion')=='success','Windows required native gate missing or failed')
    req([s.get('name') for s in rows if s.get('name') in WINDOWS_STEPS]==list(WINDOWS_STEPS),'Windows gate order changed')
    return run_id,attempt,public

def windows_release(rid):
    tag=f"mr2-stable-windows-stage-{a.ident('MR_WINDOWS_RUN_ID')}-{a.ident('MR_WINDOWS_ATTEMPT')}"
    r=a.api('GET',f'/releases/{rid}')
    req(r.get('id')==rid and r.get('tag_name')==tag and r.get('draft') is True and r.get('prerelease') is True and r.get('target_commitish')==gitpin('MR_WINDOWS_PUBLIC_SHA'),'Wrong private Windows candidate')
    assets=r.get('assets',[]);req(len(assets)==5 and {x.get('name') for x in assets}==WINDOWS_STAGE,'Unexpected Windows draft inventory')
    return r

def exact_windows_record(p,run_id,attempt,public):
    keys={'schema','platform','version','stage_tag','source_base','source_overlay','public_sha','run_id','run_attempt','native_gates','wintun','exe','assets'}
    req(set(p)==keys,'Windows provenance schema mismatch')
    req({k:p[k] for k in ('schema','platform','version','stage_tag','source_base','source_overlay','public_sha','run_id','run_attempt')}=={'schema':1,'platform':'windows-x64','version':VERSION,'stage_tag':f'mr2-stable-windows-stage-{run_id}-{attempt}','source_base':WINDOWS_BASE,'source_overlay':WINDOWS_OVERLAY,'public_sha':public,'run_id':run_id,'run_attempt':attempt},'Windows provenance identity mismatch')
    req(set(p['native_gates'])==WINDOWS_GATES and all(v is True for v in p['native_gates'].values()),'Windows native proof incomplete')
    req(p['wintun']=={'authenticode':'Valid','sha256':WINTUN_SHA},'Native official Wintun proof missing')
    exe=p['exe'];req(set(exe)=={'authenticode','sha256','size'} and exe['authenticode']=='NotSigned' and a.HEX.fullmatch(exe['sha256']) and type(exe['size']) is int and 0<exe['size']<=128<<20,'Windows executable metadata invalid')
    req(set(p['assets'])==WINDOWS_STAGE-{WINDOWS_PROVENANCE},'Windows provenance inventory mismatch')
    for n,m in p['assets'].items():
        req(set(m)=={'sha256','size'} and a.HEX.fullmatch(m['sha256']) and type(m['size']) is int and 0<m['size']<=a.CAPS[n],'Windows asset bounds invalid')

def pe_amd64(data):
    req(len(data)>64 and data[:2]==b'MZ','Invalid PE signature')
    off=struct.unpack_from('<I',data,60)[0]
    req(off+26<=len(data) and data[off:off+4]==b'PE\0\0' and struct.unpack_from('<H',data,off+4)[0]==0x8664 and struct.unpack_from('<H',data,off+24)[0]==0x20b,'Non-AMD64 PE')

def verify_windows_zip(path,record):
    names_required={'miniroute-windows2.exe','wintun.dll','README.md','SHA256SUMS.txt',
        'licenses/Wintun-0.14.1/LICENSE.txt','licenses/OISD/OISD-LICENSE.txt','licenses/OISD/OISD-NOTICE.md','licenses/cargo/quiche-0.30.2/COPYING','licenses/cargo/boring-sys-5.7.2/deps/boringssl/LICENSE'}
    with zipfile.ZipFile(path) as z:
        infos=z.infolist();names={i.filename for i in infos}
        req(0<len(infos)<=10000 and len(names)==len(infos) and len({n.casefold() for n in names})==len(names) and names_required<=names,'Windows package contents mismatch')
        req(sum(i.file_size for i in infos)<=512<<20,'Windows archive expansion too large')
        for i in infos:
            n=i.filename
            req(not i.is_dir() and not i.flag_bits&1 and not stat.S_ISLNK(i.external_attr>>16) and '\\' not in n and all(s not in ('','.','..') for s in n.split('/')) and not n.startswith('/') and ':' not in n and i.file_size<=128<<20,'Unsafe Windows archive entry')
            req(n in {'miniroute-windows2.exe','wintun.dll','README.md','SHA256SUMS.txt'} or n.startswith('licenses/'),'Unexpected Windows package content')
            req(not re.search(r'(?i)(fixture[-_]?profile|self-test-result|private-prototype|\.jks$|\.pem$|\.key$)',n),'Unexpected sensitive/test file')
        req(z.testzip() is None,'Corrupt Windows ZIP')
        executable=z.read('miniroute-windows2.exe');dll=z.read('wintun.dll');pe_amd64(executable);pe_amd64(dll)
        req(len(executable)==record['exe']['size'] and sha(executable)==record['exe']['sha256'] and sha(dll)==WINTUN_SHA,'Windows binary differs from native tested payload')
        expected=sha(executable)+'  miniroute-windows2.exe\n'+WINTUN_SHA+'  wintun.dll\n'
        req(z.read('SHA256SUMS.txt').decode('ascii').replace('\r\n','\n')==expected,'Invalid internal binary checksums')
        req(len(z.read('README.md'))<=1<<20,'Windows documentation too large')
    return record['exe']['sha256']

def windows_png(path):
    raw=path.read_bytes()
    req(0<len(raw)<=a.CAPS[path.name] and raw.startswith(b"\x89PNG\r\n\x1a\n"),'Invalid Windows screenshot PNG')
    off=8;geometry=None;seen_data=False;done=False
    while off<len(raw):
        req(off+12<=len(raw),'Truncated screenshot')
        n=struct.unpack_from('>I',raw,off)[0];kind=raw[off+4:off+8];end=off+8+n
        req(end+4<=len(raw),'Screenshot chunk bounds');data=raw[off+8:end]
        req(zlib.crc32(kind+data)&0xffffffff==struct.unpack_from('>I',raw,end)[0],'Screenshot CRC mismatch')
        if geometry is None:
            req(kind==b'IHDR' and n==13,'Screenshot header missing')
            geometry=struct.unpack_from('>II',data)
            req(240<=geometry[0]<=3840 and 240<=geometry[1]<=2160,'Windows screenshot bounds')
        elif kind==b'IHDR':raise a.Refusal('Duplicate screenshot header')
        elif kind==b'IDAT':seen_data=True
        elif kind==b'IEND':
            req(n==0 and end+4==len(raw),'Screenshot end mismatch');done=True
        off=end+4
    req(geometry is not None and seen_data and done,'Incomplete Windows screenshot')
    return geometry

def reviewed_asset_id(release,meta,pin_name):
    # The reviewed trust anchors are the immutable draft identity, exact asset
    # name, byte length and SHA-256. Resolve the numeric asset ID only inside
    # the existing authorized publisher, and bind it before every download.
    rows=[x for x in release['assets'] if x.get('name')==meta['name']]
    req(len(rows)==1,'Reviewed asset missing or duplicated')
    asset=rows[0];a.matches(asset,meta)
    pid=asset.get('id');req(type(pid) is int and pid>0,'Invalid reviewed asset identity')
    if pin_name in os.environ:
        req(pid==a.ident(pin_name),'Reviewed asset ID changed')
    return pid

def reviewed_windows(d):
    run_id,attempt,public=windows_run()
    rid=a.ident('MR_WINDOWS_RELEASE_ID');r=windows_release(rid)
    meta=a.expected(WINDOWS_PROVENANCE,'MR_WINDOWS_PROVENANCE');pid=reviewed_asset_id(r,meta,'MR_WINDOWS_PROVENANCE_ID')
    a.download(rid,pid,meta,d/WINDOWS_PROVENANCE,verify_release=windows_release)
    p=json.loads((d/WINDOWS_PROVENANCE).read_bytes());exact_windows_record(p,run_id,attempt,public)
    for n,m in p['assets'].items():
        matches=[x for x in r['assets'] if x.get('name')==n];req(len(matches)==1,'Unknown Windows asset')
        a.download(rid,matches[0]['id'],{'name':n,**m},d/n,verify_release=windows_release)
    review_sha(p['assets'][WINDOWS_DARK],'MR_WINDOWS_DARK');review_sha(p['assets'][WINDOWS_LIGHT],'MR_WINDOWS_LIGHT')
    req(windows_png(d/WINDOWS_DARK)==windows_png(d/WINDOWS_LIGHT) and p['assets'][WINDOWS_DARK]['sha256']!=p['assets'][WINDOWS_LIGHT]['sha256'],'Windows screenshot pair invalid')
    expected=p['assets'][WINDOWS]['sha256']+'  '+WINDOWS+'\n'
    req((d/WINDOWS_SUMS).read_text(encoding='ascii').replace('\r\n','\n')==expected,'Windows stage checksum mismatch')
    verify_windows_zip(d/WINDOWS,p)
    return p

def index_payload(apk,windows):
    req(0<apk['size']<=128<<20 and 0<windows['size']<=256<<20,'Stable asset bound mismatch')
    req(apk['name']==a.APK and windows['name']==WINDOWS and a.HEX.fullmatch(apk['sha256']) and a.HEX.fullmatch(windows['sha256']),'Stable asset metadata mismatch')
    return {'schema':1,'product':'MiniRoute','channel':'stable','sequence':SEQ,'version':VERSION,'tag':TAG,
        'android':{'package':a.PACKAGE,'version_code':int(a.CODE),'signer_sha256':a.CERT,'file':a.APK,'size':apk['size'],'sha256':apk['sha256']},
        'windows':{'arch':'x86_64','file':WINDOWS,'size':windows['size'],'sha256':windows['sha256']}}

def verify_envelope(data,payload):
    req(0<len(data)<=32768,'Stable envelope size invalid')
    e=json.loads(data);req(set(e)=={'payload','signature'} and base64.b64decode(e['payload'],validate=True)==payload and len(base64.b64decode(e['signature'],validate=True))==64,'Stable envelope invalid')
    return base64.b64decode(e['signature'],validate=True)

def signed_index(d,apk,windows):
    payload=jbytes(index_payload(apk,windows));req(len(payload)<=16384,'Oversize stable payload')
    p=d/'payload.json';sig=d/'payload.sig';p.write_bytes(payload)
    req(a.DOMAIN==b'MiniRoute/update/stable/2\0','Wrong signing domain')
    a.sign_manifest(p,sig)  # Existing fixed production key; verifies against pinned Ed25519 public key.
    data=jbytes({'payload':base64.b64encode(payload).decode('ascii'),'signature':base64.b64encode(sig.read_bytes()).decode('ascii')})
    verify_envelope(data,payload)
    (d/INDEX).write_bytes(data)
    executable=Path(a.env('MR_STABLE_INDEX_VERIFIER'))
    req(executable.is_absolute() and executable.is_file() and not executable.is_symlink(),'Native verifier absent')
    # No release credentials or signing secrets cross into the native verifier environment.
    (d/'previous-index.json').write_bytes(previous_index())
    q=subprocess.run([str(executable),str(d/INDEX),str(d/'previous-index.json')],env={'PATH':os.environ.get('PATH','/usr/bin:/bin')},capture_output=True,timeout=60)
    req(q.returncode==0 and q.stdout.strip()==b'MR_STABLE_NATIVE_INDEX_VERIFIED','Native production updater refused signed index')
    return data

def final_release(rid,*,draft):
    r=a.api('GET',f'/releases/{rid}')
    req(r.get('id')==rid and r.get('tag_name')==TAG and r.get('target_commitish')==os.environ.get('MR_FINAL_TARGET_SHA',a.env('GITHUB_SHA')) and r.get('draft') is draft and r.get('prerelease') is False,'Final release identity/state changed')
    return r

def check_inventory(r,metas):
    assets=r.get('assets',[])
    req(len(assets)==len(FINAL) and {x.get('name') for x in assets}==FINAL,'Unexpected final release inventory')
    ids={}
    for x in assets:
        n=x['name'];a.matches(x,metas[n])
        if r.get('draft') is False:
            req(x.get('browser_download_url')==f'https://github.com/{a.REPO}/releases/download/{TAG}/{n}','Unexpected stable download URL')
        ids[n]=x['id']
    return ids

def publish_final(d,metas):
    # No release or index mutation before both exact reviews, verification and signing.
    legacy();previous_index();no_final()
    notes=("MiniRoute 2.0.3 — Android и Windows.\n\nAndroid автоматически запоминает успешный вариант соединения для сети и предпочитает его при повторном подключении. Проверки подлинности и защиты сохраняются, правила не изменены. Windows обновлён до общей версии канала без изменений сетевого движка.\n\n"
           "Android: проверен сценарий повторного подключения после успешного защищённого соединения, а также загрузка и проверка подписанного предыдущего APK без установки. При переходе с 2.0.0 или 2.0.1 установите APK поверх приложения, если встроенная загрузка падает.\n\n"
           "Windows 10 (2004 и новее) и Windows 11 x64:  проверены нативные локальные сценарии, но не физический компьютер и сеть пользователя. Внешний транспорт IPv4, маршрутизация через туннель, защита действует только в сеансе; EXE без Authenticode, официальный Wintun подписан.\n\n"
           "Android 1.x и 2.x — отдельные приложения; данные 1.x не переносятся автоматически. Обновление 2.x устанавливается поверх прежней версии. "
           "Старый релиз 1.39 сохранён. SHA-256 и подписанный индекс приложены.")
    r=a.api('POST','/releases',{'tag_name':TAG,'target_commitish':a.env('GITHUB_SHA'),'name':'MiniRoute 2.0.3','body':notes,'draft':True,'prerelease':False,'make_latest':'false'},201)
    rid=r['id'];req(type(rid) is int and rid>0,'Invalid final draft id')
    check=lambda r:final_release(r,draft=True)
    req(not check(rid)['assets'],'Final draft not empty')
    for n in sorted(FINAL):
        aid,m=a.upload(rid,d/n,n,verify_release=check);req(m==metas[n],'Final staged metadata changed')
    ids=check_inventory(check(rid),metas)
    with tempfile.TemporaryDirectory() as td:
        fetched=Path(td)
        for n in sorted(FINAL):a.download(rid,ids[n],metas[n],fetched/n,verify_release=check)
        req(a.check_apk(fetched/a.APK,True)==a.check_apk(d/a.APK,True),'Remote final Android payload changed')
        req((fetched/INDEX).read_bytes()==(d/INDEX).read_bytes(),'Remote signed index differs')
    legacy();previous_index()
    a.api('PATCH',f'/releases/{rid}',{'draft':False,'prerelease':False,'make_latest':'false'})
    check_inventory(final_release(rid,draft=False),metas);legacy()
    return rid

def confirm_index_readback(blob,data):
    # GitHub contents API can briefly return the exact former index after a
    # successful branch move. Re-read only that known stale value, never mutate
    # again or tolerate a competing/unexpected index.
    for attempt in range(4):
        r=a.api('GET','/contents/'+INDEX_PATH+'?ref=main')
        observed=base64.b64decode(r['content'])
        if r.get('sha')==blob and observed==data:return
        req(r.get('sha')==PREVIOUS_INDEX_BLOB and sha(observed)==PREVIOUS_INDEX_SHA,'Committed index mismatch')
        if attempt<3:time.sleep(3)
    raise a.Refusal('Committed index not yet confirmed via Contents API')

def commit_index(data,rid,metas):
    # Advance only from the reviewed exact 2.0.2 signed index; reject competing changes.
    # A non-force branch move guarantees no concurrent commit is lost.
    check_inventory(final_release(rid,draft=False),metas);legacy();previous_index()
    blob=a.api('POST','/git/blobs',{'content':base64.b64encode(data).decode('ascii'),'encoding':'base64'},201)['sha']
    req(re.fullmatch('[0-9a-f]{40}',blob) is not None,'Invalid index blob')
    for attempt in range(2):
        check_inventory(final_release(rid,draft=False),metas);legacy();previous_index()
        head=a.api('GET','/git/ref/heads/main')['object']['sha']
        root=a.api('GET','/git/commits/'+head)['tree']['sha']
        tree=a.api('POST','/git/trees',{'base_tree':root,'tree':[{'path':INDEX_PATH,'mode':'100644','type':'blob','sha':blob}]},201)['sha']
        commit=a.api('POST','/git/commits',{'message':'Publish signed MiniRoute 2.0.3 stable update index [skip ci]','tree':tree,'parents':[head]},201)['sha']
        req(all(re.fullmatch('[0-9a-f]{40}',x) for x in (head,root,tree,commit)),'Invalid Git object')
        # Recheck previous signed index immediately before fast-forward; retry only a rejected lease.
        previous_index()
        try:a.api('PATCH','/git/refs/heads/main',{'sha':commit,'force':False})
        except a.Refusal as e:
            if attempt==0 and ('status 422 ' in str(e) or 'status 409 ' in str(e)):continue
            raise
        confirm_index_readback(blob,data)
        legacy();check_inventory(final_release(rid,draft=False),metas)
        return commit
    raise a.Refusal('Concurrent main update prevented signed index; do not overwrite')

def verify_raw(data):
    # Client URL verification, no token, no arbitrary redirects. A bounded cache
    # delay is possible; never roll back an already verified index commit.
    path='/alfabetatester/MiniRoute-Releases/main/'+INDEX_PATH
    for attempt in range(3):
        try:
            c=http.client.HTTPSConnection('raw.githubusercontent.com',443,timeout=20,context=ssl.create_default_context())
            try:
                c.request('GET',path,headers={'User-Agent':'MiniRoute-stable-release-verifier','Cache-Control':'no-cache'})
                r=c.getresponse();raw=r.read(32769)
                if r.status==200 and raw==data:return
            finally:c.close()
        except (OSError,http.client.HTTPException):pass
        if attempt<2:time.sleep(5)
    raise a.Refusal('Committed index not yet confirmed via raw public URL')

def main():
    a.scope();req(a.promoting() and a.VERSION==VERSION and a.CODE=='20012' and a.DOMAIN==b'MiniRoute/update/stable/2\0','Wrong stable publication scope')
    legacy();previous_index();no_final()
    with tempfile.TemporaryDirectory() as td:
        root=Path(td);android_dir=root/'android';windows_dir=root/'windows';final=root/'final'
        for d in (android_dir,windows_dir,final):d.mkdir(mode=0o700)
        original,assets=a.reviewed_record(a.ident('MR_REVIEWED_RELEASE_ID'),android_dir)
        review_sha(assets[a.DARK],'MR_ANDROID_DARK'); review_sha(assets[a.LIGHT],'MR_ANDROID_LIGHT')
        record=reviewed_windows(windows_dir)
        a.sign_apk(android_dir/a.UNSIGNED,final/a.APK)
        (final/WINDOWS).write_bytes((windows_dir/WINDOWS).read_bytes())
        verify_windows_zip(final/WINDOWS,record)
        apk=a.item_meta(final/a.APK,a.APK);windows=a.item_meta(final/WINDOWS,WINDOWS)
        data=signed_index(final,apk,windows)
        (final/a.SUMS).write_text(apk['sha256']+'  '+a.APK+'\n'+windows['sha256']+'  '+WINDOWS+'\n',encoding='ascii')
        (final/a.CERTFILE).write_text(a.CERT+'\n',encoding='ascii')
        metas={n:a.item_meta(final/n,n) for n in FINAL}
        a.check_stage_run();windows_run();legacy();previous_index()
        rid=publish_final(final,metas)
        print(f'Verified public stable release {rid}; Android SHA256 {apk["sha256"]}; Windows SHA256 {windows["sha256"]}')
        commit=commit_index(data,rid,metas)
        print(f'Verified signed stable index commit {commit}; index SHA256 {sha(data)}')
        verify_raw(data)
        print('MiniRoute stable 2.0.3 published, client index verified, reviewed GitHub Latest and legacy rollback preserved.')
if __name__=='__main__':
    try:main()
    except a.Refusal as e: print('Stable gate refused:',str(e));raise SystemExit(1)
    except Exception as e: print('Stable release operation failed; inspect verified release/index state before any retry.',type(e).__name__);raise SystemExit(1)
