"""Render actual interactive POSIX PTY command output, with captions and no audio.
Optional recording dependencies: Pillow, system ffmpeg, DejaVu fonts, bash.
The app itself uses only Python standard library.
"""
import os,pty,fcntl,termios,struct,time,select,subprocess,tempfile,json,math,textwrap
from pathlib import Path
from PIL import Image,ImageDraw,ImageFont
ROOT=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='sitehandoff-demo-') as tmp:
    D=Path(tmp); env=os.environ.copy();env.update(TERM='dumb',PS1='site$ ',PROMPT_COMMAND='',D=str(D),PYTHONUNBUFFERED='1')
    chapters=[
      ('01 / FIND THE BLOCKERS','python -m sitehandoff scan examples/broken --severity blocker --out "$D/broken.json"','Scan the two-page fictional website. Six launch blockers, nine review warnings. No network access.',11),
      ('02 / REFUSE AN INCOMPLETE HANDOFF','python -m sitehandoff receipt examples/broken "$D/broken.json" --reviewer Demo --out "$D/blocked.json"','The actual receipt command rejects a site with unresolved blockers.',8),
      ('03 / RECHECK THE REVISED EXPORT','python -m sitehandoff scan examples/ready --out "$D/ready.json"','The revised sample has zero blockers. Its external destination remains unverified offline.',9),
      ('04 / COMPARE THE TWO BUILDS','python -m sitehandoff compare "$D/broken.json" "$D/ready.json"','Compare exact reports: fourteen findings resolved, one warning remains.',7),
      ('05 / RECORD HUMAN REVIEW','python -m sitehandoff receipt examples/ready "$D/ready.json" --reviewer Demo --ack 9fa0ae19a6cdf3f8 --out "$D/receipt.json"','Acknowledge the remaining warning and bind the receipt to the exact scanned files. Not a launch approval.',10),
      ('06 / VERIFY THE PRODUCT','python -m unittest discover -s tests -q','The real test suite runs locally. No customer data, credentials, external URLs or browser actions.',7),
    ]
    master,slave=pty.openpty();fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,160,0,0))
    proc=subprocess.Popen(['bash','--noediting','--noprofile','--norc','-i'],cwd=ROOT,env=env,stdin=slave,stdout=slave,stderr=slave,start_new_session=True);os.close(slave)
    events=[];t0=time.monotonic();blocks=[]
    def poll(seconds):
        deadline=time.monotonic()+max(0,seconds)
        while time.monotonic()<deadline:
            good,_,_=select.select([master],[],[],min(.025,max(0,deadline-time.monotonic())))
            if good:
                try:data=os.read(master,65536)
                except OSError:return
                if data:events.append((time.monotonic()-t0,data.decode('utf-8','replace')))
    def send(line):
        for ch in line:os.write(master,ch.encode());poll(.012)
        os.write(master,b'\n')
    poll(.35)
    for title,command,caption,dur in chapters:
        start=time.monotonic()-t0;send(command);poll(dur-(time.monotonic()-t0-start));end=time.monotonic()-t0;blocks.append((start,end,title,caption));print(title,round(end-start,2),flush=True)
    poll(.25);end=time.monotonic()-t0;os.write(master,b'exit\n');proc.wait(timeout=5);os.close(master)
    transcript=''.join(s for _,s in events).replace('\r\n','\n');assert '\x08' not in transcript and '\x1b' not in transcript;assert '6 BLOCKER(S)' in transcript and '0 BLOCKER(S)' in transcript and 'Resolve all blockers' in transcript and '14 resolved' in transcript and 'Source-bound preflight receipt saved' in transcript and 'Ran 51 tests' in transcript and (D/'receipt.json').exists() and not (D/'blocked.json').exists()
    receipt=json.loads((D/'receipt.json').read_text());assert receipt['blockers']==0 and receipt['warnings']==1
    (ROOT/'docs'/'demo-transcript.txt').write_text(transcript,encoding='utf8')
    fps=24;frames=math.ceil(end*fps);duration=frames/fps
    W,H=1280,720;f='/usr/share/fonts/truetype/dejavu/'
    mono=ImageFont.truetype(f+'DejaVuSansMono.ttf',17);regular=ImageFont.truetype(f+'DejaVuSans.ttf',20);small=ImageFont.truetype(f+'DejaVuSans.ttf',15);head=ImageFont.truetype(f+'DejaVuSans-Bold.ttf',28)
    def screen(history,cols=108,rows=21):
        completed=[];cur=''
        for ch in history:
            if ch=='\n':completed.append(cur);cur=''
            elif ch=='\r':pass
            elif ch=='\b':cur=cur[:-1]
            elif ord(ch)>=32 and ch!='\x7f':
                cur+=ch
                if len(cur)==cols:completed.append(cur);cur=''
        return (completed+[cur])[-rows:]
    out=ROOT/'docs'/'demo.mp4'
    enc=subprocess.Popen(['ffmpeg','-hide_banner','-loglevel','error','-y','-f','rawvideo','-pixel_format','rgb24','-video_size',f'{W}x{H}','-framerate',str(fps),'-i','-','-c:v','libx264','-preset','veryfast','-crf','19','-pix_fmt','yuv420p','-movflags','+faststart','-an',str(out)],stdin=subprocess.PIPE)
    history='';idx=0;block=0;last=None;framebytes=None
    for j in range(frames):
        t=j/fps
        while idx<len(events) and events[idx][0]<=t:history+=events[idx][1];idx+=1
        while block+1<len(blocks) and t>=blocks[block][1]:block+=1
        _,_,title,caption=blocks[block];key=(idx,block,int(t*2)%2)
        if key!=last:
            im=Image.new('RGB',(W,H),'#0b1726');d=ImageDraw.Draw(im)
            d.text((42,22),'SITEHANDOFF',font=head,fill='#f5f9ff');d.text((274,32),'STATIC RELEASE QA  /  ACTUAL INTERACTIVE TERMINAL',font=small,fill='#88c7c3')
            d.rounded_rectangle((42,73,1238,570),radius=14,fill='#07111d',outline='#30495d',width=2)
            d.text((62,91),title,font=head,fill='#6be5b5');d.line((63,129,1215,129),fill='#30495d',width=1)
            for k,line in enumerate(screen(history)):
                color='#dbe8f3'
                if line.startswith('site$'):color='#7fe0b3'
                elif 'BLOCKER' in line or 'Error:' in line:color='#f2a294'
                elif 'WARNING' in line:color='#f1ca81'
                elif 'resolved' in line or 'receipt saved' in line or line=='OK':color='#79dcb4'
                d.text((62,139+20*k),line,font=mono,fill=color)
            d.rectangle((42,588,1238,591),fill='#33495e');d.rectangle((42,588,42+round(1196*t/duration),591),fill='#62dfa9')
            for k,line in enumerate(textwrap.wrap(caption,94)):d.text((44,606+25*k),line,font=regular,fill='#eef6fb')
            d.text((44,682),'SYNTHETIC EXAMPLES · OFFLINE · NO CERTIFICATION OR PUBLICATION',font=small,fill='#9ab1c4')
            framebytes=im.tobytes();last=key
        enc.stdin.write(framebytes)
    enc.stdin.close();assert enc.wait()==0
    subprocess.run(['ffmpeg','-v','error','-i',str(out),'-f','null','-'],check=True)
    print(f'Actual PTY demo encoded {duration:.3f}s at {fps}fps, {frames} frames; {out.stat().st_size} bytes.',flush=True)
