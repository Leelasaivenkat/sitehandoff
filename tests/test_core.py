import json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from sitehandoff.core import scan,compare,receipt,_resolve

GOOD='<!doctype html><html lang="en"><head><title>Page</title><meta name="description" content="A page"><meta name="viewport" content="width=device-width"></head><body>{}</body></html>'
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)/'site';self.root.mkdir();self.put('index.html',GOOD.format('<h1 id="top">Hello</h1>'))
    def tearDown(self):self.tmp.cleanup()
    def put(self,name,content):
        p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(content.encode() if isinstance(content,str) else content);return p
    def rules(self):return [x['rule'] for x in scan(self.root)['findings']]
    def page(self,markup):self.put('index.html',GOOD.format(markup))
    def test_clean(self):self.assertEqual(scan(self.root)['blockers']+scan(self.root)['warnings'],0)
    def test_repeatable(self):self.assertEqual(scan(self.root),scan(self.root))
    def test_source_hash_changes_asset(self):
        self.put('image.png',b'1');a=scan(self.root)['source_digest'];self.put('image.png',b'2');self.assertNotEqual(a,scan(self.root)['source_digest'])
    def test_root_index_required(self):
        (self.root/'index.html').unlink();self.assertIn('ROOT_INDEX',self.rules())
    def test_link_fragment(self):
        self.page('<a href="docs/page.html#good">Go</a>');self.put('docs/page.html',GOOD.format('<h1 id="good">Good</h1>'));self.assertNotIn('MISSING_FRAGMENT',self.rules())
    def test_missing_fragment(self):self.page('<a href="#missing">Go</a>');self.assertIn('MISSING_FRAGMENT',self.rules())
    def test_missing_target(self):self.page('<script src="absent.js"></script>');self.assertIn('MISSING_TARGET',self.rules())
    def test_root_absolute_directory(self):
        self.page('<a href="/docs/">Go</a>');self.put('docs/index.html',GOOD.format('yes'));self.assertNotIn('MISSING_TARGET',self.rules())
    def test_absolute_escape(self):self.page('<a href="/../secret.txt">Go</a>');self.assertIn('OUTSIDE_ROOT',self.rules())
    def test_encoded_escape(self):self.page('<a href="%2e%2e/secret.txt">Go</a>');self.assertIn('OUTSIDE_ROOT',self.rules())
    def test_backslashes_unsafe(self):self.page('<a href="..\\secret.txt">Go</a>');self.assertIn('UNSAFE_URL',self.rules())
    def test_file_scheme_unsafe(self):self.page('<a href="file:///etc/passwd">Go</a>');self.assertIn('UNSAFE_URL',self.rules())
    def test_javascript_scheme_unsafe(self):self.page('<a href="javascript:alert(1)">Go</a>');self.assertIn('UNSAFE_URL',self.rules())
    def test_external_secret_not_reported(self):
        self.page('<a href="https://example.invalid/?secret=TOPSECRET">Go</a><a href="mailto:person@example.invalid">Contact</a>')
        result=scan(self.root);self.assertEqual(result['external_refs_not_fetched'],2);self.assertNotIn('TOPSECRET',json.dumps(result));self.assertNotIn('person@example',json.dumps(result))
    def test_local_query_ignored(self):self.page('<a href="index.html?secret=42">Go</a>');self.assertEqual(scan(self.root)['blockers'],0)
    def test_percent_encoded_space(self):
        self.page('<a href="my%20page.html">Go</a>');self.put('my page.html',GOOD.format('yes'));self.assertNotIn('MISSING_TARGET',self.rules())
    def test_legacy_anchor(self):self.page('<a name="legacy"></a><a href="#legacy">Go</a>');self.assertNotIn('MISSING_FRAGMENT',self.rules())
    def test_non_html_fragment_review(self):self.put('doc.pdf',b'abc');self.page('<a href="doc.pdf#page=2">Go</a>');self.assertIn('FRAGMENT_REVIEW',self.rules())
    def test_base_is_blocker(self):self.page('<base href="/other/"><a href="missing.html">Go</a>');r=self.rules();self.assertIn('BASE_REVIEW',r);self.assertNotIn('MISSING_TARGET',r)
    def test_duplicate_id(self):self.page('<div id="a"></div><div id="a"></div>');self.assertIn('DUPLICATE_ID',self.rules())
    def test_basic_metadata(self):self.put('index.html','<html><body>Hi</body></html>');self.assertTrue({'TITLE_MISSING','DESCRIPTION_MISSING','LANG_MISSING','VIEWPORT_MISSING'}<=set(self.rules()))
    def test_alt(self):self.page('<img src="a.png"><img src="a.png" alt="">');self.put('a.png',b'image');self.assertEqual(self.rules().count('MISSING_ALT'),1)
    def test_labels(self):self.page('<label for="a">A</label><input id="a"><label>B<input></label><input aria-label="C"><input hidden type="hidden"><input>');self.assertEqual(self.rules().count('LABEL_REVIEW'),1)
    def test_valid_aria_labelledby(self):self.page('<span id="lab">Label</span><input aria-labelledby="lab">');self.assertNotIn('LABEL_REVIEW',self.rules())
    def test_broken_aria_labelledby(self):self.page('<input aria-labelledby="missing">');self.assertIn('LABEL_REVIEW',self.rules())
    def test_insecure_form(self):self.page('<form action="http://example.invalid"><input aria-label="field"></form>');self.assertIn('FORM_INSECURE',self.rules())
    def test_missing_form_action(self):self.page('<form><input aria-label="field"></form>');self.assertIn('FORM_ACTION_REVIEW',self.rules())
    def test_password_get(self):self.page('<form><input type="password" aria-label="Password"></form>');self.assertIn('PASSWORD_GET',self.rules())
    def test_password_post(self):self.page('<form method="post" action="https://example.invalid/login"><input type="password" aria-label="Password"></form>');self.assertNotIn('PASSWORD_GET',self.rules())
    def test_formaction_override(self):self.page('<form action="/api"><button formaction="http://example.invalid">Submit</button></form>');self.assertIn('FORM_INSECURE',self.rules())
    def test_placeholder_visible_not_script(self):self.page('<p>Coming soon</p><script>let t="coming soon";</script>');self.assertEqual(self.rules().count('PLACEHOLDER'),1)
    def test_placeholder_todo(self):self.page('<p>TODO: add price</p>');self.assertIn('PLACEHOLDER',self.rules())
    def test_finding_cap(self):
        self.page('<img>'*20)
        with patch('sitehandoff.core.MAX_FINDINGS_PER_PAGE',5):
            result=scan(self.root);self.assertIn('SCAN_LIMIT',[f['rule'] for f in result['findings']]);self.assertLessEqual(len(result['findings']),6)
    def test_ref_cap(self):
        self.page('<a href="index.html">A</a>'*5)
        with patch('sitehandoff.core.MAX_REFS_PER_PAGE',3):
            result=scan(self.root);self.assertIn('SCAN_LIMIT',[f['rule'] for f in result['findings']]);self.assertEqual(result['local_refs_checked'],3)
    def test_no_private_directories(self):self.put('.git/private.txt','secret');a=scan(self.root);self.assertEqual(a['files'],1)
    def test_binary_not_parsed(self):self.put('asset.bin',b'\xff\xfe\x00');self.assertNotIn('UNREADABLE',self.rules())
    def test_html_bad_encoding(self):self.put('bad.html',b'\xff');self.assertIn('UNREADABLE',self.rules())
    def test_size_limit(self):
        self.put('large.dat',b'12345')
        with patch('sitehandoff.core.MAX_FILE',4):self.assertIn('SCAN_LIMIT',self.rules())
    def test_symlink_never_followed(self):
        outside=Path(self.tmp.name)/'secret';outside.write_text('private')
        try:(self.root/'external').symlink_to(outside)
        except (OSError,NotImplementedError):self.skipTest('symlink unsupported by runner')
        self.assertIn('SYMLINK_SKIPPED',self.rules());self.assertEqual(scan(self.root)['files'],1)
    def test_compare(self):
        self.page('<a href="x">Go</a>');old=scan(self.root);self.page('fixed');d=compare(old,scan(self.root));self.assertEqual(len(d['resolved']),1);self.assertEqual(len(d['new']),0)
    def test_receipt_clean(self):self.assertEqual(receipt(self.root,scan(self.root),'Reviewer',[])['blockers'],0)
    def test_receipt_blocker(self):
        self.page('<a href="#missing">Go</a>')
        with self.assertRaisesRegex(ValueError,'Resolve'):receipt(self.root,scan(self.root),'Reviewer',[])
    def test_receipt_dirty_source(self):
        old=scan(self.root);self.page('change')
        with self.assertRaisesRegex(ValueError,'changed'):receipt(self.root,old,'Reviewer',[])
    def test_receipt_tampered_report(self):
        old=scan(self.root);old['files']=0
        with self.assertRaisesRegex(ValueError,'changed'):receipt(self.root,old,'Reviewer',[])
    def test_receipt_warning_ack(self):
        self.page('<p>Coming soon</p>');r=scan(self.root)
        with self.assertRaisesRegex(ValueError,'acknowledged'):receipt(self.root,r,'Reviewer',[])
        self.assertEqual(receipt(self.root,r,'Reviewer',[r['findings'][0]['id']])['warnings'],1)
    def test_receipt_unknown_ack(self):
        with self.assertRaisesRegex(ValueError,'acknowledged'):receipt(self.root,scan(self.root),'Reviewer',['fake'])
    def test_link_resolution_no_traversal(self):
        self.assertEqual(_resolve('../index.html','docs/page.html'),('local','index.html',''))
        self.assertEqual(_resolve('../../index.html','docs/page.html')[0],'outside')
if __name__=='__main__':unittest.main()
