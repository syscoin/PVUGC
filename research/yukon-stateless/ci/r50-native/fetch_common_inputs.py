#!/usr/bin/env python3
"""Credential-isolated retrieval of pinned public-common proof inputs.

Run only in the separate trusted metadata step. The popped GH_READ_TOKEN is
used for fixed GitHub API URLs, never a redirect host, child process or file.
This helper does not run Lean, adopt artifacts, or establish their proof validity.
"""
from __future__ import annotations
import argparse, datetime, hashlib, json, os, re, shutil, stat, time, urllib.error, urllib.parse, urllib.request, zipfile
from pathlib import Path, PurePosixPath

API='https://api.github.com'
REPO='syscoin/PVUGC'
RUN=48750398977
HEAD='ff3563d3fddf2fe77517b14acccb3917fb824921'
ATTEMPT=1
PUBLIC='54398711633e6cc4ed9c821c6c32f5474100f076'
TRUSTED='4ec66126dec5d108f3a2cd3862802d3bc6b7131d'
PUBLIC_CLOSURE='f844107e7d4da6157d5a9ca0ca240d605e15273e132b46503db871bd59a7781e'
SEED='2f7a89222cbc69f48b4643f39d96adb4f6ed1e583d558cf694f5b48af598f28c'
FIRST_ID=16503334698
FIRST_BYTES=28521981
FIRST_SHA='5a106a98a2a480767b9a598879b237f9c6493668a29c4c9e4ec3f54d5b84805c'
FIRST_MANIFEST='01700b2787dd1395c25c15565157597bdf9ba963248cc7908903a45073271520'
NATIVE_CLOSURE='63f716d838451a6bcd289b55f20bc4eac1c39ebccc4f3a966c26b06befb25b32'
ZIP_CAP=512*1024**2
MANIFEST_CAP=16*1024**2
RESERVE=640*1024**2
HEX40=re.compile('[0-9a-f]{40}\\Z')
HEX64=re.compile('[0-9a-f]{64}\\Z')
NAME=re.compile(r'public809-common-(?:[0-9]{2}|final)-48750398977-1\Z')

class FetchError(Exception):pass
def need(value,code):
    if not value:raise FetchError(code)
def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def pairs(items):
    result={}
    for k,v in items:
        need(k not in result,'DUPLICATE_JSON_KEY');result[k]=v
    return result
def js(data):
    try:return json.loads(data,object_pairs_hook=pairs)
    except (ValueError,UnicodeError):raise FetchError('INVALID_JSON') from None
def save(path,obj):path.write_text(json.dumps(obj,indent=2)+'\n')
def safe_name(raw):
    need(isinstance(raw,str) and raw and '\\' not in raw and '\0' not in raw,'UNSAFE_ZIP_PATH')
    p=PurePosixPath(raw)
    need(not p.is_absolute() and '..' not in p.parts and '.' not in raw.split('/') and str(p)==raw and
         all(re.fullmatch('[A-Za-z0-9_.+-]+',x) for x in p.parts),'UNSAFE_ZIP_PATH')
    return p

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):return None

def signed_url(url):
    """A signed value is returned to the caller, never logged or persisted."""
    need(isinstance(url,str) and len(url)<=16384,'INVALID_SIGNED_REDIRECT')
    try:u=urllib.parse.urlsplit(url);port=u.port
    except ValueError:raise FetchError('INVALID_SIGNED_REDIRECT') from None
    host=(u.hostname or '').lower()
    allowed=any(host.endswith(s) and host!=s[1:] for s in
                ['.blob.core.windows.net','.actions.githubusercontent.com','.githubusercontent.com'])
    need(u.scheme=='https' and allowed and port in [None,443] and not u.username and not u.password and
         not u.fragment and '\r' not in url and '\n' not in url and '\\' not in url,
         'UNTRUSTED_SIGNED_REDIRECT')
    return url

class Client:
    def __init__(self,token,opener=None):
        need(isinstance(token,str) and token and '\r' not in token and '\n' not in token,'AUTOMATIC_READ_TOKEN_REQUIRED')
        self._token=token
        self.opener=opener or urllib.request.build_opener(NoRedirect())
    def close(self):self._token=None
    def _open(self,url,api=False):
        if api:
            need(url.startswith(API+'/repos/'+REPO+'/actions/') and '?' not in url.split(API,1)[0], 'UNTRUSTED_API_URL')
            parsed=urllib.parse.urlsplit(url)
            need(parsed.scheme=='https' and parsed.netloc=='api.github.com' and not parsed.username and not parsed.fragment,
                 'UNTRUSTED_API_URL')
            headers={'Authorization':'Bearer '+self._token,'Accept':'application/vnd.github+json',
                     'X-GitHub-Api-Version':'2022-11-28','User-Agent':'yukon-native-proof-input-reader'}
        else:
            signed_url(url)
            headers={'Accept':'application/octet-stream','User-Agent':'yukon-native-proof-input-reader'}
        req=urllib.request.Request(url,headers=headers,method='GET')
        try:return self.opener.open(req,timeout=30)
        except urllib.error.HTTPError as e:
            if e.code in [301,302,303,307,308]:return e
            raise FetchError('GITHUB_HTTP_'+str(e.code) if api else 'DOWNLOAD_HTTP_'+str(e.code)) from None
        except (OSError,urllib.error.URLError):raise FetchError('API_NETWORK_FAILED' if api else 'DOWNLOAD_NETWORK_FAILED') from None
    def api_json(self,path):
        need(path.startswith('/repos/'+REPO+'/actions/') and '..' not in path and '\\' not in path,'UNTRUSTED_API_PATH')
        with self._open(API+path,api=True) as response:
            need(response.status==200,'UNEXPECTED_API_REDIRECT_OR_STATUS')
            raw=response.read(MANIFEST_CAP+1);need(len(raw)<=MANIFEST_CAP,'API_JSON_SIZE_CAP')
        return js(raw)
    def archive_response(self,artifact_id):
        need(type(artifact_id) is int and artifact_id>0,'INVALID_ARTIFACT_ID')
        response=self._open(API+f'/repos/{REPO}/actions/artifacts/{artifact_id}/zip',api=True)
        for _ in range(4):
            if response.status==200:return response
            need(response.status in [301,302,303,307,308],'INVALID_ARCHIVE_RESPONSE')
            target=response.headers.get('Location');response.close()
            # There is deliberately no API header, cookie, referer or token on
            # any signed-host request, including every subsequent redirect.
            response=self._open(signed_url(target),api=False)
        response.close();raise FetchError('REDIRECT_LIMIT')

def native_observation(env):
    try:run=int(env['GITHUB_RUN_ID']);attempt=int(env['GITHUB_RUN_ATTEMPT']);head=env['GITHUB_SHA']
    except (KeyError,TypeError,ValueError):raise FetchError('ACTUAL_NATIVE_RUN_ENV_REQUIRED') from None
    need(run>0 and run!=RUN and attempt>0 and isinstance(head,str) and HEX40.fullmatch(head) and head!='0'*40,
         'INVALID_NATIVE_RUN_OBSERVATION')
    return dict(run_id=run,workflow_head=head,run_attempt=attempt)

def check_run(row):
    need(row.get('id')==RUN and row.get('head_sha')==HEAD and row.get('run_attempt')==ATTEMPT and
         row.get('repository',{}).get('full_name')==REPO,'COMMON_RUN_IDENTITY_CHANGED')
    need(row.get('status') in ['queued','in_progress','completed','waiting','pending','requested'], 'INVALID_COMMON_RUN_STATUS')
    return {k:row.get(k) for k in ['id','head_sha','run_attempt','status','conclusion','created_at','updated_at']}

def check_metadata(row,first=False):
    need(type(row.get('id')) is int and row['id']>0 and row.get('expired') is False and NAME.fullmatch(row.get('name','')),
         'INVALID_COMMON_ARTIFACT_IDENTITY')
    w=row.get('workflow_run',{})
    need(w.get('id')==RUN and w.get('head_sha')==HEAD,'COMMON_ARTIFACT_RUN_CHANGED')
    n=row.get('size_in_bytes');d=row.get('digest')
    need(type(n) is int and 0<n<=ZIP_CAP and isinstance(d,str) and d.startswith('sha256:') and HEX64.fullmatch(d[7:]),
         'AUTHENTICATED_ARTIFACT_SIZE_DIGEST_REQUIRED')
    if first:
        need(row['id']==FIRST_ID and n==FIRST_BYTES and d=='sha256:'+FIRST_SHA and
             row['name']==f'public809-common-01-{RUN}-1','INITIAL_ARTIFACT_PIN_CHANGED')
    try:when=datetime.datetime.fromisoformat(row['created_at'].replace('Z','+00:00'))
    except (KeyError,TypeError,ValueError):raise FetchError('INVALID_ARTIFACT_CREATED_TIME') from None
    need(when.tzinfo is not None,'INVALID_ARTIFACT_CREATED_TIME')
    return when

def identity(row):return {k:row[k] for k in ['id','name','size_in_bytes','digest','workflow_run','expired']}

def download(client,row,dest,deadline):
    check_metadata(row,first=row['id']==FIRST_ID)
    p=dest/f"artifact{row['id']}.zip";mp=dest/f"artifact{row['id']}.metadata.json"
    if p.exists() or mp.exists():
        need(p.is_file() and not p.is_symlink() and mp.is_file() and not mp.is_symlink(),'INCOMPLETE_EXISTING_ARTIFACT_PAIR')
        old=js(mp.read_bytes());check_metadata(old,first=row['id']==FIRST_ID)
        need(identity(old)==identity(row),'EXISTING_AUTHENTICATED_METADATA_CHANGED')
        need(p.stat().st_size==row['size_in_bytes'] and sha(p)==row['digest'][7:],'EXISTING_ARTIFACT_DIGEST_CHANGED')
        reused=True
    else:
        need(shutil.disk_usage(dest).free>=row['size_in_bytes']+RESERVE,'DOWNLOAD_CAPACITY_FLOOR')
        part=dest/f"artifact{row['id']}.partial";need(not part.exists(),'EXISTING_PARTIAL_DOWNLOAD')
        h=hashlib.sha256();count=0
        with client.archive_response(row['id']) as response,part.open('xb') as f:
            declared=response.headers.get('Content-Length')
            if declared is not None:
                need(declared.isdecimal() and int(declared)==row['size_in_bytes'],'DOWNLOAD_DECLARED_LENGTH_CHANGED')
            while True:
                need(time.monotonic()<deadline,'DOWNLOAD_DEADLINE')
                block=response.read(1024*1024)
                if not block:break
                count+=len(block)
                need(count<=row['size_in_bytes'] and count<=ZIP_CAP,'DOWNLOAD_SIZE_CAP')
                need(shutil.disk_usage(dest).free>=len(block)+RESERVE,'DOWNLOAD_CAPACITY_FLOOR')
                f.write(block);h.update(block)
        need(count==row['size_in_bytes'] and h.hexdigest()==row['digest'][7:],'DOWNLOAD_ACTUAL_SIZE_DIGEST_CHANGED')
        part.rename(p);save(mp,row);reused=False
    return dict(artifact_id=row['id'],zip_path=str(p.resolve()),metadata_path=str(mp.resolve()),
                zip_sha256=sha(p),metadata_sha256=sha(mp),reused_without_download=reused,
                created_at=row['created_at'])

def manifest_from_zip(path,expected_targets,seed_modules):
    seen=set();total=0;manifest=None;manifest_item=None
    try:
        with zipfile.ZipFile(path) as z:
            need(len(z.infolist())<=4096,'ZIP_MEMBER_COUNT_CAP')
            for item in z.infolist():
                name=str(safe_name(item.filename.rstrip('/') if item.is_dir() else item.filename))
                need(name not in seen,'DUPLICATE_ZIP_MEMBER');seen.add(name)
                mode=(item.external_attr>>16)&0xffff
                if item.is_dir():
                    need(stat.S_IFMT(mode) in [0,stat.S_IFDIR] and not item.flag_bits&1,'NONREGULAR_OR_ENCRYPTED_ZIP_MEMBER')
                    continue
                need(not stat.S_ISLNK(mode) and stat.S_IFMT(mode) in [0,stat.S_IFREG] and not item.flag_bits&1,
                     'NONREGULAR_OR_ENCRYPTED_ZIP_MEMBER')
                need(0<=item.file_size<=ZIP_CAP,'ZIP_MEMBER_SIZE_CAP');total+=item.file_size
                need(total<=2*ZIP_CAP,'ZIP_TOTAL_SIZE_CAP')
                if name=='manifest.json':
                    need(item.file_size<=MANIFEST_CAP,'MANIFEST_SIZE_CAP')
                    manifest_item=item
            # Validate every member header before parsing the manifest bytes.
            if manifest_item is not None:
                with z.open(manifest_item) as f:raw=f.read(MANIFEST_CAP+1)
                need(len(raw)==manifest_item.file_size,'MANIFEST_ACTUAL_SIZE_CHANGED');manifest=js(raw)
    except (zipfile.BadZipFile,RuntimeError,EOFError):raise FetchError('INVALID_ZIP') from None
    need(isinstance(manifest,dict),'CHECKPOINT_MANIFEST_MISSING')
    m=manifest;s=m.get('state',{})
    need(m.get('kind')=='GENUINE_NORMAL_LAKE_PUBLIC_COMPONENT_DELTA_NOT_CERTIFICATE' and
         m.get('public_source_commit')==PUBLIC and m.get('trusted_commit')==TRUSTED and
         m.get('source_manifest_sha256')==PUBLIC_CLOSURE and m.get('seed_archive_sha256')==SEED and
         m.get('mode')=='full624' and m.get('traces_modified') is False and m.get('private_engine_included') is False,
         'PUBLIC_MANIFEST_PIN_CHANGED')
    need(s.get('targets')==expected_targets and s.get('seed_modules')==seed_modules and
         s.get('public_source_commit')==PUBLIC and s.get('trusted_commit')==TRUSTED and
         s.get('source_manifest_sha256')==PUBLIC_CLOSURE and s.get('seed_archive_sha256')==SEED and
         s.get('full_certificate') is False and s.get('official_verification') is False and
         s.get('seed_normal_lake_validated') is True,'PUBLIC_STATE_PIN_CHANGED')
    done=s.get('completed');exported=s.get('exported')
    need(isinstance(done,list) and done==expected_targets[:len(done)],'INVALID_REPORTED_COMPLETED_PREFIX')
    need(isinstance(exported,list) and len(exported)==len(set(exported)) and set(exported)<=set(done),'INVALID_EXPORTED_HISTORY')
    need([r.get('module') for r in m.get('modules',[])]==[n for n in done if n not in set(exported)],'INVALID_FRESH_PUBLIC_ROWS')
    return m

def artifact_list(client):
    rows=[];seen=set()
    for page in range(1,21):
        data=client.api_json(f'/repos/{REPO}/actions/runs/{RUN}/artifacts?per_page=100&page={page}')
        batch=data.get('artifacts');need(isinstance(batch,list),'INVALID_ARTIFACT_LIST')
        for r in batch:
            if not NAME.fullmatch(r.get('name','')):continue
            check_metadata(r);need(r['id'] not in seen,'DUPLICATE_ARTIFACT_METADATA');seen.add(r['id']);rows.append(r)
        if len(batch)<100:break
    else:raise FetchError('ARTIFACT_PAGE_CAP')
    rows.sort(key=lambda r:(check_metadata(r),r['id']),reverse=True)
    return rows

def fetch(client,phase,package,dest,timeout,poll_seconds,native):
    need(0<timeout<=7200 and 0<poll_seconds<=20,'INVALID_FETCH_TIME_BOUNDS')
    need(sha(package/'PUBLIC-CHECKPOINT01-MANIFEST.json')==FIRST_MANIFEST and
         sha(package/'CLOSURE-NATIVE.json')==NATIVE_CLOSURE,'LOCAL_FROZEN_MANIFEST_CHANGED')
    first=js((package/'PUBLIC-CHECKPOINT01-MANIFEST.json').read_bytes())
    target=first['state']['targets'];seed=first['state']['seed_modules'];unlockers=js((package/'CLOSURE-NATIVE.json').read_bytes())['public_unlockers']
    need(len(target)==624 and len(seed)==150 and len(unlockers)==6,'LOCAL_PARTITION_CHANGED')
    dest.mkdir(parents=True,exist_ok=True);need(not dest.is_symlink(),'SYMLINKED_DOWNLOAD_DIRECTORY')
    deadline=time.monotonic()+timeout;rows={};observations=[];reported=[];selected=set()
    def consume(meta):
        entry=download(client,meta,dest,deadline)
        m=manifest_from_zip(Path(entry['zip_path']),target,seed)
        if meta['id']==FIRST_ID:need(m==first,'INITIAL_MANIFEST_BYTES_CHANGED')
        entry['selected_modules']=[n for n in unlockers if any(x['module']==n for x in m['modules'])]
        rows[meta['id']]=entry
        return m
    while True:
        need(time.monotonic()<deadline,'COMMON_UNLOCKER_WAIT_DEADLINE')
        run=check_run(client.api_json(f'/repos/{REPO}/actions/runs/{RUN}'));observations.append(run)
        if phase=='initial':
            meta=client.api_json(f'/repos/{REPO}/actions/artifacts/{FIRST_ID}');check_metadata(meta,first=True);consume(meta);break
        listed=artifact_list(client)
        if listed:
            latest=consume(listed[0]);reported=[n for n in unlockers if n in latest['state']['completed']]
            if reported==unlockers:
                for meta in listed:
                    m=latest if meta['id']==listed[0]['id'] else consume(meta)
                    selected.update(r['module'] for r in m['modules'] if r['module'] in unlockers)
                    if selected==set(unlockers):break
                need(selected==set(unlockers),'COMPLETED_UNLOCKER_ARTIFACT_ROWS_MISSING')
                break
        need(run['status']!='completed','COMMON_RUN_TERMINAL_BEFORE_UNLOCKERS')
        print(json.dumps(dict(event='waiting_for_completed_common_unlockers',reported_completed=len(reported),required=6)),flush=True)
        remaining=deadline-time.monotonic();need(remaining>0,'COMMON_UNLOCKER_WAIT_DEADLINE');time.sleep(min(poll_seconds,remaining))
    ordered=sorted(rows.values(),key=lambda r:(r['created_at'],r['artifact_id']))
    chosen=ordered if phase=='initial' else [r for r in ordered if r['selected_modules']]
    return dict(kind='PINNED_PUBLIC_COMMON_INPUT_FETCH_NOT_PROOF_VALIDATION',phase=phase,
      run_id=RUN,workflow_head=HEAD,run_attempt=ATTEMPT,public_source_commit=PUBLIC,
      native_run_observation=native,observed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
      artifacts=chosen,inspected_artifacts_without_required_rows=[r for r in ordered if r not in chosen],
      common_run_observations=observations,
      reported_completed_unlockers=reported if phase=='unlockers' else [],selected_unlockers=[n for n in unlockers if n in selected],
      original_signed_urls_saved=False,credentials_written=False,compiler_started=False,
      actual_proof_validation_pending=True)

def main():
    # Popped immediately; the compiler is a later, separate workflow step.
    token=os.environ.pop('GH_READ_TOKEN',None)
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--phase',choices=['initial','unlockers'],required=True)
    ap.add_argument('--package',type=Path,default=Path(__file__).resolve().parent)
    ap.add_argument('--evidence',type=Path,required=True);ap.add_argument('--timeout-seconds',type=int,default=7200)
    ap.add_argument('--poll-seconds',type=int,default=20);a=ap.parse_args();e=a.evidence.resolve();e.mkdir(parents=True,exist_ok=True)
    client=None
    try:
        native=native_observation(os.environ);client=Client(token);token=None
        observation=dict(repository=REPO,**native);op=e/'native-run-observation.json'
        if op.exists():need(op.is_file() and not op.is_symlink() and js(op.read_bytes())==observation,'NATIVE_RUN_OBSERVATION_CHANGED')
        else:save(op,observation)
        result=fetch(client,a.phase,a.package.resolve(),e/'common-inputs',a.timeout_seconds,a.poll_seconds,native)
        save(e/f'COMMON-INPUT-FETCH-{a.phase}.json',result)
        print(json.dumps(dict(status='AUTHENTICATED_INPUTS_DOWNLOADED_NOT_PROOF_VALIDATED',phase=a.phase,
                              artifact_count=len(result['artifacts']),compiler_started=False)))
    except Exception as error:
        # Never print arbitrary HTTP exception/response/URL representations.
        code=str(error) if isinstance(error,FetchError) else 'UNEXPECTED_'+type(error).__name__
        save(e/f'COMMON-INPUT-FETCH-{a.phase}-FAILED.json',dict(status='FAILED_NO_COMPILER',code=code,
             compiler_started=False,credentials_written=False,signed_urls_written=False))
        print(json.dumps(dict(status='FAILED_NO_COMPILER',code=code)))
        raise SystemExit(1) from None
    finally:
        token=None
        if client:client.close()

if __name__=='__main__':main()
