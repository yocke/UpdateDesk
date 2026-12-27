#!/usr/bin/python3 -I
"""Run once as administrator on a standard Debian or Ubuntu server."""
import os, sys, re, subprocess as sp, tempfile, pathlib
P = pathlib.Path
USER = "aptcheck"
HOME = P("/var/lib/aptcheck")
SHELL = "/usr/local/sbin/aptcheck-shell"
RUN = "/usr/local/sbin/aptcheck-run"
GATE = """#!/usr/bin/python3 -I
import os, sys
action = os.environ.get('SSH_ORIGINAL_COMMAND')
if sys.argv[1:] != ['-c','gateway'] or action not in ('check','upgrade','cleanup','capabilities','details'):
    sys.exit(64)
if action in ('details','check','capabilities'):
    import json,subprocess,re
    from pathlib import Path
    def read(path):
        try:return Path(path).read_text().strip()
        except OSError:return ''
    def query(*args):
        return subprocess.check_output(args,env={'PATH':'/usr/bin:/bin','LC_ALL':'C','HOME':'/var/lib/aptcheck'},
                                       stdin=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=45,text=True)
    fields=dict(line.split('=',1) for line in read('/etc/os-release').splitlines() if '=' in line)
    def field(name):return fields.get(name,'').strip('"')
    distro=field('ID')
    version=field('VERSION_ID')
    if distro=='debian':
        point=read('/etc/debian_version')
        if re.fullmatch(r'[0-9]+[.][0-9]+',point) and point.split('.')[0]==version:version=point
    if distro=='ubuntu':
        match=re.search(r'([0-9]+[.][0-9]+(?:[.][0-9]+)?)( LTS)?',field('PRETTY_NAME'))
        if match and match[1].split('.')[:2]==version.split('.')[:2]:
            version=match[1]
    if action!='details':
        suffix=' LTS' if distro=='ubuntu' and ' LTS' in field('PRETTY_NAME') else ''
        print('UD_OS '+distro+' '+version+suffix,flush=True)
if action=='details':
    installed={}
    for line in query('/usr/bin/dpkg-query','-W','-f=${db:Status-Status}\\t${Package}\\t${Architecture}\\t${Version}\\n').splitlines():
        parts=line.split('\\t')
        if len(parts)==4 and parts[0]=='installed':
            installed[(parts[1],parts[2])]=parts[3]
    newer={}
    warning=''
    try:
        for line in query('/usr/bin/apt','-o','APT::Color=0','list','--upgradable').splitlines():
            if not line or line.startswith('Listing'):continue
            parts=line.split()
            if len(parts)>=3 and '/' in parts[0]:
                item=(parts[0].split('/')[0].split(':')[0],parts[2])
                if item in installed:
                    newer[item]=parts[1]
                    continue
            warning='Some APT candidates could not be matched.'
    except (OSError,subprocess.SubprocessError):warning='APT candidate lookup failed.'
    rows=[[p,a,v,newer.get((p,a),'')] for (p,a),v in sorted(installed.items())]
    backup=''
    for link in ('/vmlinuz.old','/boot/vmlinuz.old'):
        try:
            path=Path(link)
            if path.is_symlink() and path.is_file():
                image=path.resolve().name
                if image.startswith('vmlinuz-'):
                    backup=image[8:]
                    break
        except (OSError,RuntimeError):pass
    print(json.dumps(dict(backup=backup,distro=distro,pretty=field('PRETTY_NAME'),version=version,
          running=os.uname().release,reboot=os.path.exists('/var/run/reboot-required'),
          packages=rows,warning=warning),separators=(',',':')))
    sys.exit(0)
if action=='capabilities':
    import hashlib
    def digest(path):
        try:return hashlib.sha256(Path(path).read_bytes()).hexdigest()
        except OSError:return '0'*64
    print('UD_SHA256 '+digest('/usr/local/sbin/aptcheck-shell')+' '+digest('/usr/local/sbin/aptcheck-run'))
    print('cleanup-v1')
    print('os-v1')
    print('details-v1')
    print('point-version-v1')
    print('boot-v1')
    print('UD_BOOT '+read('/proc/sys/kernel/random/boot_id'))
if action=='capabilities':
    sys.exit(0)
if action!='cleanup':
    with open(os.devnull,'rb') as null:
        os.dup2(null.fileno(),0)
os.execve('/usr/bin/sudo',['sudo','-n','--','/usr/local/sbin/aptcheck-run',action],
          {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
"""
WORKER = """#!/usr/bin/python3 -I
import os, sys, subprocess, fcntl
if os.geteuid() or sys.argv[1:] not in (['check'], ['upgrade'], ['cleanup']):
    sys.exit(64)
os.chdir('/')
env = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', HOME='/root', LC_ALL='C',
           DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='l')
lock = open('/var/lib/aptcheck/run.lock', 'a')
try:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit('Another UpdateDesk operation is running.')
def apt(*args):
    result = subprocess.run(['/usr/bin/apt-get','-o','DPkg::Lock::Timeout=60',*args],
                            env=env, stdin=subprocess.DEVNULL)
    if result.returncode:
        sys.exit(result.returncode)
import re
def kernel_packages(lines):
    kernel=re.compile(r'^(?:linux-image(?:-unsigned)?|linux-headers|linux-modules(?:-extra)?|linux-kbuild|linux-compiler)-')
    kernels=[]
    others=[]
    for line in lines:
        match=re.match(r'^Inst (\\S+) (?:\\[(\\S+)\\] )?\\(',line)
        if not match or match[2]:continue
        (kernels if kernel.match(match[1]) else others).append(match[1])
    return kernels,others
def kernel_mode(lines):
    # A Debian kernel ABI arrives as a new package. Allow only those, never a removal or another new package.
    if any(line.startswith(('Remv ','Purg ')) for line in lines):return 'plain'
    kernels,others=kernel_packages(lines)
    if others:return 'plain'
    return 'allow' if kernels else 'same'
def capture(*args):
    result=subprocess.run(['/usr/bin/apt-get','-o','DPkg::Lock::Timeout=60',*args],
                          env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,text=True,errors='replace')
    if result.returncode:
        sys.stdout.write(result.stdout)
        sys.exit(result.returncode)
    return result.stdout
def simulate(action):
    r=subprocess.run(['/usr/bin/apt-get','-s',action],env=env,stdin=subprocess.DEVNULL,
                     stdout=subprocess.PIPE,text=True,errors='replace')
    if r.returncode:raise RuntimeError('APT simulation failed for '+action)
    return r.stdout.splitlines()

def archive_size(line):
    m=re.search(r'\\[([0-9][0-9,]*(?:\\.[0-9]+)?)\\s*([kKMGT]?)B\\]$',line.strip())
    if not m:return None
    return round(float(m[1].replace(',',''))*1000**['','K','M','G','T'].index(m[2].upper()))

def package_sizes():
    r=subprocess.run(['/usr/bin/dpkg-query','-W','-f=${Package}\\t${Architecture}\\t${Installed-Size}\\t${db:Status-Status}\\n'],
                     env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,text=True,errors='replace')
    sizes={}
    if not r.returncode:
        for line in r.stdout.splitlines():
            fields=line.split('\\t')
            if len(fields)!=4 or fields[3]!='installed' or not fields[2].isdigit():continue
            pkg,arch,kib,_=fields
            size=int(kib)*1024
            sizes[pkg+':'+arch]=size
            sizes[pkg]=size if pkg not in sizes else None
    return sizes

def cached_downloads():
    # An empty download cache has nothing for autoclean to count. Listing it is cheaper than another APT scan.
    for folder in ('/var/cache/apt/archives','/var/cache/apt/archives/partial'):
        try:names=os.listdir(folder)
        except OSError:return True
        if any(name.endswith(('.deb','.deb.partial')) for name in names):return True
    return False
def plan():
    lines=simulate('autoremove')
    if any(line.startswith(('Inst ','Conf ')) for line in lines):
        raise ValueError('Unexpected package changes. Resolve pending upgrades first.')
    removed=[line for line in lines if line.startswith(('Remv ','Purg '))]
    if any(os.uname().release in line for line in removed):
        raise ValueError('Refusing to remove running kernel packages.')
    sizes=package_sizes() if removed else {}
    packages=[(line[5:],sizes.get(line.split()[1])) for line in removed]
    archives=[]
    if cached_downloads():
        archives=[(line[4:],archive_size(line)) for line in simulate('autoclean') if line.startswith('Del ')]
    return packages,archives

def total(items):
    return None if any(size is None for _,size in items) else sum(size for _,size in items)

def fmt(size):
    if size is None:return 'size unavailable'
    for unit in ('B','kB','MB','GB','TB'):
        if size<1000 or unit=='TB':return f'{size:.3g} {unit}' if size<100 else f'{size:.0f} {unit}'
        size/=1000

def cleanup_status():
    try:packages,archives=plan()
    except ValueError:
        print('UD_CLEANUP review',flush=True)
        return
    except (RuntimeError,OSError):
        print('UD_CLEANUP unknown',flush=True)
        return
    size=total(packages+archives)
    print('UD_CLEANUP',len(packages),len(archives),size if size is not None else -1,flush=True)

if sys.argv[1]=='cleanup':
    import select
    try:preview=plan()
    except (RuntimeError,ValueError,OSError) as exc:sys.exit(str(exc))
    packages,archives=preview
    if not packages and not archives:
        print('UD_CLEANUP 0 0 0')
        print('Nothing to clean.')
        sys.exit(0)
    print('Estimated space to free    '+fmt(total(packages+archives)))
    print()
    print('Unused packages    '+str(len(packages))+'    '+fmt(total(packages)))
    for item,size in packages:print('  '+item+'    '+fmt(size))
    if not packages:print('  None')
    print()
    print('Obsolete cached downloads    '+str(len(archives))+'    '+fmt(total(archives)))
    for item,size in archives:print('  '+item)
    if not archives:print('  None')
    print('UD_CONFIRM_CLEANUP',flush=True)
    if not select.select([sys.stdin],[],[],300)[0] or sys.stdin.buffer.readline(16)!=b'YES\\n':
        sys.exit('Cleanup cancelled or timed out.')
    if preview!=plan():sys.exit('Removal plan changed. Preview again.')
    if packages:apt('-y','autoremove')
    if archives:apt('autoclean')
    cleanup_status()
    sys.exit(0)
apt('-o','APT::Update::Error-Mode=any','update')
planned=capture('-s','-o','APT::Get::Upgrade-Allow-New=true','-o','APT::Install-Recommends=false','upgrade')
mode=kernel_mode(planned.splitlines())
if sys.argv[1]=='check':
    if mode=='plain':apt('-s','upgrade')
    else:sys.stdout.write(planned if planned.endswith('\\n') else planned+'\\n')
elif mode=='allow':
    apt('-y','--with-new-pkgs','--no-remove','-o','APT::Install-Recommends=false','-o','Dpkg::Options::=--force-confold','upgrade')
else:
    apt('-y','--no-remove','-o','Dpkg::Options::=--force-confold','upgrade')
cleanup_status()
if os.path.exists('/var/run/reboot-required'):
    print('Reboot required. Contact the administrator.')
"""
def run(*args):
    sp.run(args, check=True)
def main():
    if os.geteuid() or len(sys.argv)!=2:
        sys.exit('Use sudo /usr/bin/python3 -I install.py public-key.pub')
    import shutil
    os.environ['PATH']='/usr/sbin:/usr/bin:/sbin:/bin'
    missing=[tool for tool in ('apt-get','sudo','visudo','useradd','ssh-keygen','install') if not shutil.which(tool)]
    if missing:sys.exit('Missing server tools: '+', '.join(missing))
    key = P(sys.argv[1]).read_text().split()
    if len(key)<2 or key[0]!='ssh-ed25519' or not re.fullmatch('[A-Za-z0-9+/]+=*',key[1]):
        sys.exit('Expected an Ed25519 public key')
    host = P('/etc/ssh/ssh_host_ed25519_key.pub').read_text().strip()
    rule = P('/etc/sudoers.d/aptcheck')
    import pwd,hashlib
    auth=HOME/'.ssh/authorized_keys'
    line='restrict,command="gateway" ssh-ed25519 '+key[1]+'\n'
    oldrule=f'{USER} ALL=(root) NOPASSWD: {RUN} check, {RUN} upgrade\n'
    newrule=oldrule.rstrip()+f', {RUN} cleanup\n'
    try:account=pwd.getpwnam(USER)
    except KeyError:account=None
    if account:
        if account.pw_dir!=str(HOME) or account.pw_shell!=SHELL or not account.pw_uid:
            sys.exit('Unrecognized account. No changes made.')
        for path in (HOME,HOME/'.ssh',auth,P(SHELL),P(RUN),rule):
            if path in (P(SHELL),P(RUN)):
                if not os.path.lexists(path):continue
                if not path.is_file() or path.stat().st_nlink!=1:sys.exit('Unsafe helper file.')
            if path.is_symlink() or path.stat().st_uid or path.stat().st_mode & 0o022:
                sys.exit('Unsafe installation path. No changes made.')
        if auth.read_text()!=line or rule.read_text() not in (oldrule,newrule):
            sys.exit('Custom key or permissions found. No changes made.')
    elif any(os.path.lexists(p) for p in (HOME,SHELL,RUN,rule)):
        sys.exit('Unrecognized installation files. No changes made.')
    os.umask(0o022)
    with tempfile.TemporaryDirectory() as tmp:
        def put(name,data,target,mode,validate=None):
            target=P(target)
            expected=hashlib.sha256(data.encode()).digest()
            if account and target.exists():
                if hashlib.sha256(target.read_bytes()).digest()==expected and (target.stat().st_mode & 0o7777)==int(mode,8):
                    return
                if target in (P(SHELL),P(RUN)):
                    with tempfile.NamedTemporaryFile(dir=HOME,prefix=name+'-backup-',delete=False) as backup:
                        backup.write(target.read_bytes())
                        print('Saved original helper in '+backup.name)
            path = P(tmp)/name
            path.write_text(data)
            if validate: run(*validate,str(path))
            with tempfile.TemporaryDirectory(dir=target.parent) as stage:
                staged=P(stage)/name
                run('install','-o','root','-g','root','-m',mode,str(path),str(staged))
                if hashlib.sha256(staged.read_bytes()).digest()!=expected:sys.exit('Staged file verification failed.')
                os.replace(staged,target)
        if not account:
            HOME.mkdir(mode=0o755)
            (HOME/'.ssh').mkdir(mode=0o755)
        compile(GATE,SHELL,'exec')
        compile(WORKER,RUN,'exec')
        put('worker',WORKER,RUN,'0755')
        if not account:
            put('shell',GATE,SHELL,'0755')
            put('key',line,auth,'0644',['ssh-keygen','-lf'])
            run('useradd','--system','--no-create-home','--home-dir',str(HOME),'--shell',SHELL,USER)
        put('rule',newrule,rule,'0440',['visudo','-cf'])
        if account:put('shell',GATE,SHELL,'0755')
    print('Paste this server host key into UpdateDesk:\n'+host)
if __name__=='__main__': main()












