"""Read-only static-export checks. No browser, network or executable content."""
from __future__ import annotations
import hashlib, json, os, posixpath, re, stat
from collections import Counter
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit, unquote

VERSION='0.1.0'
MAX_FILES=5000
MAX_FILE=4*1024*1024
MAX_TOTAL=64*1024*1024
MAX_FINDINGS_PER_PAGE=500
MAX_REFS_PER_PAGE=10000
HTML_EXT={'.html','.htm'}
IGNORED={'.git','.svn','node_modules','__pycache__'}
RULES={
 'ROOT_INDEX':('blocker','No index.html at the export root.','Add the entry page or point SiteHandoff at the actual export root.'),
 'SCAN_LIMIT':('blocker','Input exceeded a documented scan limit.','Audit a smaller export or remove generated/dependency directories first.'),
 'SYMLINK_SKIPPED':('blocker','Symbolic link was not followed.','Replace it with a regular in-tree export file or remove it.'),
 'UNREADABLE':('blocker','A file could not be read safely.','Check the file type, encoding, permissions and export integrity.'),
 'TITLE_MISSING':('warning','Page title is missing or empty.','Write a concise, specific document title.'),
 'DESCRIPTION_MISSING':('warning','Meta description is missing or empty.','Add a truthful, page-specific description if appropriate.'),
 'LANG_MISSING':('warning','Document language is not declared.','Set html lang to the page language.'),
 'VIEWPORT_MISSING':('warning','Viewport metadata is missing.','Add a responsive viewport declaration and test on mobile.'),
 'DUPLICATE_ID':('blocker','An HTML id is repeated on this page.','Assign unique IDs and update references.'),
 'BASE_REVIEW':('blocker','A base href changes browser URL resolution; local references not evaluated.','Remove the base tag from the static export or manually resolve paths before approving.'),
 'UNSAFE_URL':('blocker','A local reference uses an unsupported or unsafe URL syntax.','Use a supported path or an HTTPS URL; avoid file or JavaScript URLs.'),
 'OUTSIDE_ROOT':('blocker','A reference escapes the supplied export root.','Correct the relative route; do not link to machine-local paths.'),
 'MISSING_TARGET':('blocker','A local link or asset target does not exist in the export.','Correct the path or include the target file.'),
 'MISSING_FRAGMENT':('blocker','A local HTML target has no matching anchor.','Correct the fragment or add its target id/name.'),
 'FRAGMENT_REVIEW':('warning','Fragment could not be verified for a non-HTML resource or text fragment.','Check this target manually in the actual browser.'),
 'REVIEWS_EXTERNAL':('warning','External references found; no external URL was fetched.','Verify external destinations manually with the intended environment.'),
 'MISSING_ALT':('warning','An image has no alt attribute.','Add informative alt text or empty alt for decorative images.'),
 'LABEL_REVIEW':('warning','No supported explicit or wrapping label detected for a form control.','Provide a programmatic label and test with assistive technology.'),
 'FORM_ACTION_REVIEW':('warning','Form destination is absent, relative, or external HTTPS and unverified offline.','Verify real endpoint, transport, server-side validation, consent and failure states.'),
 'FORM_INSECURE':('blocker','Form action uses an insecure or unsupported URL scheme.','Use the intended HTTPS submission endpoint; do not expose user data.'),
 'PASSWORD_GET':('blocker','A form with a password field uses GET or omits method.','Use POST over HTTPS and a properly designed authentication flow.'),
 'PLACEHOLDER':('warning','Visible copy looks like launch placeholder language.','Review the indicated line and replace or explicitly accept the placeholder.'),
}

@dataclass(frozen=True)
class Finding:
    rule:str; page:str; line:int; ordinal:int=1
    def record(self):
        sev,msg,fix=RULES[self.rule]
        fingerprint=hashlib.sha256(f'{self.rule}\0{self.page}\0{self.line}\0{self.ordinal}'.encode()).hexdigest()[:16]
        return {'id':fingerprint,'severity':sev,'rule':self.rule,'page':self.page,'line':self.line,'message':msg,'action':fix}

@dataclass
class Page:
    path:str; findings:list[Finding]=field(default_factory=list); ids:set[str]=field(default_factory=set)
    anchors:set[str]=field(default_factory=set); refs:list[tuple[str,int]]=field(default_factory=list)
    labels:set[str]=field(default_factory=set); controls:list[tuple[dict,int,bool]]=field(default_factory=list)
    form_stack:list[tuple[str,int]]=field(default_factory=list); title:list[str]=field(default_factory=list)
    title_depth:int=0; hidden_depth:int=0; label_depth:int=0
    has_lang:bool=False; has_description:bool=False; has_viewport:bool=False; base_href:bool=False
    counts:Counter=field(default_factory=Counter)
    def add(self,rule,line=1):
        if len(self.findings)>=MAX_FINDINGS_PER_PAGE:
            if not any(f.rule=='SCAN_LIMIT' for f in self.findings):self.findings.append(Finding('SCAN_LIMIT',self.path,line))
            return
        key=(rule,line); self.counts[key]+=1;self.findings.append(Finding(rule,self.path,line,self.counts[key]))

class Parser(HTMLParser):
    def __init__(self,p:Page):
        super().__init__(convert_charrefs=True);self.p=p
    def ref(self,raw,line):
        if len(self.p.refs)>=MAX_REFS_PER_PAGE:self.p.add('SCAN_LIMIT',line);return
        self.p.refs.append((raw,line))
    def handle_starttag(self,tag,attrs):
        p=self.p; line=self.getpos()[0]; a={k:v or '' for k,v in attrs}
        if tag in {'script','style','template','pre','code','textarea'}:p.hidden_depth+=1
        if tag=='title':p.title_depth+=1
        if tag=='html' and a.get('lang','').strip():p.has_lang=True
        if tag=='meta':
            n=a.get('name','').lower(); val=a.get('content','').strip()
            if n=='description' and val:p.has_description=True
            if n=='viewport' and val:p.has_viewport=True
        if 'id' in a and a['id']:
            if a['id'] in p.ids:p.add('DUPLICATE_ID',line)
            p.ids.add(a['id']);p.anchors.add(a['id'])
        if tag=='a' and a.get('name'):p.anchors.add(a['name'])
        if tag=='base' and 'href' in a:p.base_href=True
        if tag in {'a','area','link'} and 'href' in a:self.ref(a['href'],line)
        if tag in {'img','script','iframe','source','audio','video','track','embed','input'} and 'src' in a:self.ref(a['src'],line)
        if tag=='video' and 'poster' in a:self.ref(a['poster'],line)
        if tag=='img' and 'alt' not in a:p.add('MISSING_ALT',line)
        if tag=='label':
            p.label_depth+=1
            if a.get('for'):p.labels.add(a['for'])
        if tag=='form':
            method=a.get('method','get').strip().lower(); p.form_stack.append((method,line)); self.form_action(a.get('action',''),line)
        if tag in {'button','input'} and 'formaction' in a:self.form_action(a['formaction'],line)
        if tag in {'input','textarea','select'}:
            typ=a.get('type','text').lower() if tag=='input' else tag
            if typ not in {'hidden','button','submit','reset','image'}:p.controls.append((a,line,p.label_depth>0))
            if typ=='password' and p.form_stack and p.form_stack[-1][0]!='post':p.add('PASSWORD_GET',line)
    def form_action(self,raw,line):
        try:scheme=urlsplit(raw.strip()).scheme.lower()
        except ValueError:scheme='invalid'
        if scheme not in {'','https'}:self.p.add('FORM_INSECURE',line)
        else:self.p.add('FORM_ACTION_REVIEW',line)
    def handle_startendtag(self,tag,attrs):
        self.handle_starttag(tag,attrs);self.handle_endtag(tag)
    def handle_endtag(self,tag):
        p=self.p
        if tag in {'script','style','template','pre','code','textarea'}:p.hidden_depth=max(0,p.hidden_depth-1)
        if tag=='title':p.title_depth=max(0,p.title_depth-1)
        if tag=='label':p.label_depth=max(0,p.label_depth-1)
        if tag=='form' and p.form_stack:p.form_stack.pop()
    def handle_data(self,data):
        p=self.p
        if p.title_depth:p.title.append(data)
        if not p.hidden_depth and not p.title_depth:
            for m in re.finditer(r'(?:\b(?:lorem ipsum|coming soon|under construction|replace me|your company name|tbd)\b|\btodo\s*:)',data,re.I):
                p.add('PLACEHOLDER',self.getpos()[0]+data[:m.start()].count('\n'))
    def finish(self):
        p=self.p
        for flag,rule in [(''.join(p.title).strip(),'TITLE_MISSING'),(p.has_description,'DESCRIPTION_MISSING'),(p.has_lang,'LANG_MISSING'),(p.has_viewport,'VIEWPORT_MISSING')]:
            if not flag:p.add(rule)
        for a,line,wrapped in p.controls:
            aria=a.get('aria-labelledby','').split()
            if not (wrapped or a.get('id','') in p.labels or a.get('aria-label','').strip() or (aria and all(x in p.ids for x in aria)) or a.get('title','').strip()):p.add('LABEL_REVIEW',line)
        if p.base_href:p.add('BASE_REVIEW')

def _read_file(root:Path,path:Path):
    # Do not traverse links, including reparse points visible as symbolic links.
    if path.is_symlink() or not path.resolve().is_relative_to(root):raise OSError('outside export')
    st=path.stat(follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode):raise OSError('not regular')
    if st.st_size>MAX_FILE:raise OverflowError('file too large')
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0))
    with os.fdopen(fd,'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):raise OSError('not regular')
        data=f.read(MAX_FILE+1)
    if len(data)>MAX_FILE:raise OverflowError('file too large')
    return data

def _resolve(raw, page):
    value=raw.strip()
    if not value:return ('empty',None,None)
    if '\\' in value or any(ord(c)<32 or ord(c)==127 for c in value):return ('unsafe',None,None)
    try:
        u=urlsplit(value)
        if u.scheme.lower() in {'mailto','tel','http','https','data'} or (not u.scheme and u.netloc):
            return ('external',None,None)
        if u.scheme or u.netloc:return ('unsafe',None,None)
        rawpath=unquote(u.path,errors='strict'); frag=unquote(u.fragment,errors='strict')
    except (ValueError,UnicodeError):return ('unsafe',None,None)
    if '\\' in rawpath or any(ord(c)<32 or ord(c)==127 for c in rawpath) or re.search(r'(?i)%[0-9a-f]{2}',rawpath):return ('unsafe',None,None)
    if not rawpath:target=page
    else:
        prefix='' if rawpath.startswith('/') else posixpath.dirname(page)
        components=[]
        for part in (prefix+'/'+rawpath.lstrip('/')).split('/'):
            if part in {'','.','/'}:continue
            if part=='..':
                if not components:return ('outside',None,None)
                components.pop()
            else:components.append(part)
        target='/'.join(components)
        if rawpath.endswith('/') or target=='':target=posixpath.join(target,'index.html')
    return ('local',target,frag)

def scan(path:str|Path)->dict:
    original=Path(path)
    if original.is_symlink() or not original.is_dir():raise ValueError('Supply a regular local export directory (not a symlink)')
    root=original.resolve(); names={}; pages={}; findings=[]; total=0;count=0;stop=False;external=0;local=0
    def traversal_error(error):
        try:rel=Path(error.filename).relative_to(root).as_posix()
        except (ValueError,TypeError):rel='.'
        findings.append(Finding('UNREADABLE',rel,1))
    for folder,dirs,files in os.walk(root,followlinks=False,onerror=traversal_error):
        d=Path(folder); kept=[]
        for name in sorted(dirs):
            q=d/name;rel=q.relative_to(root).as_posix()
            if name.startswith('.') or name in IGNORED:continue
            if q.is_symlink():findings.append(Finding('SYMLINK_SKIPPED',rel,1));continue
            kept.append(name)
        dirs[:]=kept
        for name in sorted(files):
            if name.startswith('.'):continue
            q=d/name;rel=q.relative_to(root).as_posix(); count+=1
            if count>MAX_FILES:findings.append(Finding('SCAN_LIMIT','.',1));stop=True;break
            if q.is_symlink():findings.append(Finding('SYMLINK_SKIPPED',rel,1));continue
            try:
                data=_read_file(root,q);total+=len(data)
                if total>MAX_TOTAL:findings.append(Finding('SCAN_LIMIT','.',1));stop=True;break
            except OverflowError:findings.append(Finding('SCAN_LIMIT',rel,1));continue
            except OSError:findings.append(Finding('UNREADABLE',rel,1));continue
            names[rel]=hashlib.sha256(data).hexdigest()
            if q.suffix.lower() in HTML_EXT:
                p=Page(rel);pages[rel]=p
                try:
                    parser=Parser(p);parser.feed(data.decode('utf-8-sig'));parser.close();parser.finish()
                except (UnicodeError,ValueError):p.add('UNREADABLE')
        if stop:break
    if 'index.html' not in names:findings.append(Finding('ROOT_INDEX','.',1))
    for p in pages.values():
        if not p.base_href:
            for raw,line in p.refs:
                kind,target,frag=_resolve(raw,p.path)
                if kind=='external':external+=1;continue
                if kind=='empty':continue
                if kind=='unsafe':p.add('UNSAFE_URL',line);continue
                if kind=='outside':p.add('OUTSIDE_ROOT',line);continue
                local+=1
                if target not in names and posixpath.join(target,'index.html') in names:target=posixpath.join(target,'index.html')
                if target not in names:p.add('MISSING_TARGET',line);continue
                if frag:
                    if ':~:text=' in frag or target not in pages:p.add('FRAGMENT_REVIEW',line)
                    elif frag not in pages[target].anchors:p.add('MISSING_FRAGMENT',line)
        findings.extend(p.findings)
    if external:findings.append(Finding('REVIEWS_EXTERNAL','.',1))
    manifest=sorted(names.items());source_digest=_digest(manifest)
    records=sorted((f.record() for f in findings),key=lambda x:(x['page'],x['line'],x['rule'],x['id']))
    counts=Counter(f['severity'] for f in records)
    return {'schema':'sitehandoff/report/1','tool_version':VERSION,'source_digest':source_digest,'files':len(names),'html_pages':len(pages),'bytes_scanned':total,'local_refs_checked':local,'external_refs_not_fetched':external,'blockers':counts['blocker'],'warnings':counts['warning'],'findings':records,'scope':'UTF-8 HTML, local regular files, no execution/network; not a certification'}

def _digest(obj):return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()

def compare(old,new):
    _validate_report(old);_validate_report(new)
    a={f['id']:f for f in old['findings']};b={f['id']:f for f in new['findings']}
    return {'schema':'sitehandoff/compare/1','old_source_digest':old['source_digest'],'new_source_digest':new['source_digest'],'new':[b[i] for i in sorted(b.keys()-a.keys())],'resolved':[a[i] for i in sorted(a.keys()-b.keys())],'unchanged':len(a.keys()&b.keys())}

def _validate_report(report):
    if not isinstance(report,dict) or report.get('schema')!='sitehandoff/report/1' or report.get('tool_version')!=VERSION:raise ValueError('Unsupported report format or version')
    if not isinstance(report.get('findings'),list) or not isinstance(report.get('source_digest'),str) or not re.fullmatch(r'[0-9a-f]{64}',report['source_digest']):raise ValueError('Invalid report fields')
    ids=[]
    for f in report['findings']:
        if not isinstance(f,dict) or not isinstance(f.get('page'),str) or not isinstance(f.get('line'),int) or not isinstance(f.get('action'),str) or not isinstance(f.get('message'),str) or not isinstance(f.get('id'),str) or not re.fullmatch(r'[0-9a-f]{16}',f['id']) or f.get('rule') not in RULES or f.get('severity')!=RULES[f['rule']][0]:raise ValueError('Invalid finding')
        ids.append(f['id'])
    if len(set(ids))!=len(ids):raise ValueError('Duplicate finding id')

def receipt(root,report,reviewer,acknowledgements):
    _validate_report(report);fresh=scan(root)
    if fresh!=report:raise ValueError('Export or report changed. Scan again before review.')
    if fresh['blockers']:raise ValueError('Resolve all blockers before a receipt can be generated.')
    if not isinstance(reviewer,str) or not reviewer.strip() or len(reviewer)>100 or any(ord(c)<32 for c in reviewer):raise ValueError('Supply a short reviewer label.')
    warnings={f['id'] for f in fresh['findings'] if f['severity']=='warning'}
    if set(acknowledgements)!=warnings:raise ValueError('Each warning must be acknowledged explicitly; unknown ids are not accepted.')
    return {'schema':'sitehandoff/receipt/1','scope':'Static preflight only; reviewer is self-declared, not authenticated. No production approval or security/accessibility certification.','reviewer':reviewer.strip(),'source_digest':fresh['source_digest'],'report_digest':_digest(fresh),'acknowledged_warning_ids':sorted(warnings),'blockers':0,'warnings':len(warnings)}
