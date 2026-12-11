#!/usr/bin/env python3
"""Offline downloader parser/redirect tests; no network or credential access."""
from pathlib import Path
import copy, hashlib, importlib.util, io, json, os, stat, tempfile, time, warnings, zipfile

P=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('common_fetch',P/'fetch_common_inputs.py')
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
results=[]
def ok(name):results.append(dict(test=name,passed=True))
def rejects(name,fn):
    try:fn()
    except v.FetchError:ok(name);return
    raise RuntimeError('Did not reject '+name)

for u in ['http://example.blob.core.windows.net/a','https://api.github.com/a',
          'https://example.com/a','https://127.0.0.1/a','https://user:pass@example.blob.core.windows.net/a',
          'https://example.blob.core.windows.net:444/a','https://example.blob.core.windows.net/a#fragment',
          'https://blob.core.windows.net/a','https://example.blob.core.windows.net/a\r\nX: bad',None]:
    rejects('unsafe redirect '+repr(u),lambda u=u:v.signed_url(u))

class Response:
    def __init__(self,status=200,headers=None,body=b''):
        self.status=status;self.headers=headers or {};self.stream=io.BytesIO(body);self.closed=False
    def read(self,n=-1):return self.stream.read(n)
    def close(self):self.closed=True
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
class Opener:
    def __init__(self,responses):self.responses=list(responses);self.requests=[]
    def open(self,request,timeout):
        self.requests.append(request);return self.responses.pop(0)

# The token literal is an in-memory test marker, not a credential. No actual
# network is available through this mock opener.
o=Opener([Response(302,{'Location':'https://test.blob.core.windows.net/a?sig=test-only'}),
          Response(307,{'Location':'https://test.actions.githubusercontent.com/b?sig=test-only'}),Response(200)])
client=v.Client('OFFLINE_TEST_MARKER',o);resp=client.archive_response(123)
assert len(o.requests)==3 and o.requests[0].get_header('Authorization')=='Bearer OFFLINE_TEST_MARKER'
for req in o.requests[1:]:
    assert req.get_header('Authorization') is None and req.get_header('Cookie') is None and req.get_header('Referer') is None
ok('API token header removed before every signed redirect')
client.close();assert client._token is None;ok('Client closes in-memory token reference')
o=Opener([Response(302,{'Location':'https://api.github.com/evil'})])
rejects('redirect cannot send API auth to a second API path',lambda:v.Client('OFFLINE_TEST_MARKER',o).archive_response(123))
assert len(o.requests)==1;ok('Forbidden redirect never receives a request')
o=Opener([Response(302,{'Location':'https://test.blob.core.windows.net/a'}) for _ in range(5)])
rejects('redirect loop bounded',lambda:v.Client('OFFLINE_TEST_MARKER',o).archive_response(123))
rejects('missing automatic token',lambda:v.Client(None,Opener([])))
rejects('token header newline',lambda:v.Client('test\nvalue',Opener([])))

first=v.js((P/'PUBLIC-CHECKPOINT01-MANIFEST.json').read_bytes())
stage=v.js((P.parent/'public-common-prebuild/staged/run48750398977-08/STAGED-MANIFEST.json').read_bytes())
inp=next(x for x in stage['inputs'] if x['artifact_id']==v.FIRST_ID)
meta=v.js(Path(inp['artifact_metadata']).read_bytes())
v.check_metadata(meta,first=True);ok('Actual authenticated artifact01 metadata parser accepted')
m=v.manifest_from_zip(Path(inp['artifact_zip']),first['state']['targets'],first['state']['seed_modules'])
assert m==first;ok('Actual original artifact01 manifest matches immutable public checkpoint pin')
for name,change in [
    ('wrong initial ID',dict(id=v.FIRST_ID+1)),('wrong initial digest',dict(digest='sha256:'+'0'*64)),
    ('wrong initial size',dict(size_in_bytes=v.FIRST_BYTES+1)),('oversized ZIP',dict(size_in_bytes=v.ZIP_CAP+1)),
    ('expired artifact',dict(expired=True)),('wrong source run',dict(workflow_run=dict(id=1,head_sha=v.HEAD))),
    ('wrong source head',dict(workflow_run=dict(id=v.RUN,head_sha='0'*40))),
    ('wrong attempt name',dict(name=f'public809-common-01-{v.RUN}-2'))]:
    x=dict(meta,**change);rejects(name,lambda x=x:v.check_metadata(x,first=True))

with tempfile.TemporaryDirectory(prefix='offline-fetch-tests-',dir=P) as raw:
    root=Path(raw)
    reuse=root/'reuse';reuse.mkdir()
    os.link(inp['artifact_zip'],reuse/f'artifact{v.FIRST_ID}.zip')
    (reuse/f'artifact{v.FIRST_ID}.metadata.json').write_bytes(Path(inp['artifact_metadata']).read_bytes())
    class NoNetwork:
        def api_json(self,path):
            if path==f'/repos/{v.REPO}/actions/runs/{v.RUN}':
                return dict(id=v.RUN,head_sha=v.HEAD,run_attempt=1,repository=dict(full_name=v.REPO),status='in_progress')
            assert path==f'/repos/{v.REPO}/actions/artifacts/{v.FIRST_ID}'
            return meta
        def archive_response(self,artifact_id):raise RuntimeError('Network must not be used for existing verified bytes')
    replay=v.fetch(NoNetwork(),'initial',P,reuse,30,20,dict(test_fixture_only=True))
    assert len(replay['artifacts'])==1 and replay['artifacts'][0]['reused_without_download'] is True
    assert replay['run_id']==v.RUN and replay['workflow_head']==v.HEAD and replay['actual_proof_validation_pending'] is True
    ok('Complete offline initial interface rehashes/reuses genuine artifact01 without download')
    (reuse/f'artifact{v.FIRST_ID}.metadata.json').unlink()
    rejects('incomplete existing artifact pair fails closed',lambda:v.download(NoNetwork(),meta,reuse,time.monotonic()+10))
    for name in ['../escape','/absolute','a//b','a/./b','a\\b']:
        zpath=root/'unsafe.zip'
        with zipfile.ZipFile(zpath,'w') as z:z.writestr(name,b'no data')
        rejects('unsafe ZIP member '+name,lambda:v.manifest_from_zip(zpath,first['state']['targets'],first['state']['seed_modules']))
    for mode in ['duplicate','symlink','bad-prefix','false-proof','missing-manifest']:
        zpath=root/(mode+'.zip');changed=copy.deepcopy(first)
        if mode=='bad-prefix':changed['state']['completed']=list(reversed(changed['state']['completed']))
        if mode=='false-proof':changed['state']['full_certificate']=True
        with warnings.catch_warnings():
            warnings.simplefilter('ignore',UserWarning)
            with zipfile.ZipFile(zpath,'w') as z:
                if mode!='missing-manifest':z.writestr('manifest.json',json.dumps(changed))
                if mode=='duplicate':z.writestr('manifest.json',json.dumps(changed))
                if mode=='symlink':
                    x=zipfile.ZipInfo('after-manifest.link');x.create_system=3;x.external_attr=(stat.S_IFLNK|0o777)<<16
                    z.writestr(x,b'/outside')
        rejects('ZIP/manifest '+mode,lambda zpath=zpath:v.manifest_from_zip(zpath,first['state']['targets'],first['state']['seed_modules']))

rejects('native observation missing actual run environment',lambda:v.native_observation({}))
rejects('native observation cannot be the common run',lambda:v.native_observation(
    dict(GITHUB_RUN_ID=str(v.RUN),GITHUB_RUN_ATTEMPT='1',GITHUB_SHA=v.HEAD)))
rejects('native observation no placeholder SHA',lambda:v.native_observation(
    dict(GITHUB_RUN_ID='1',GITHUB_RUN_ATTEMPT='1',GITHUB_SHA='0'*40)))

receipt=dict(status='PASS',scope='Offline parser, immutable artifact01 and mock redirect tests only; no network, token read, download or compiler',
             source_sha256=v.sha(P/'fetch_common_inputs.py'),tests=results,count=len(results),
             network_used=False,real_credentials_read=False,compiler_started=False,artifact_downloaded=False)
v.save(P/'FETCH-TESTS.json',receipt)
print(json.dumps(dict(status='PASS',tests=len(results),source_sha256=receipt['source_sha256'])))
