#!/usr/bin/python3 -I
"""Run once as administrator on a standard Debian or Ubuntu server."""
import os, sys, re, stat, subprocess as sp, tempfile, pathlib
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
    def scan_programs(units,comms,cmdlines,installed,newer):
        # shortcut: systemd services plus a few process names, not every container image
        noise={'accounts-daemon','apparmor','atd','bind9','blk-availability','chrony','chronyd','console-setup','containerd','cron','dbus','dns','dnsmasq','e2scrub_reap','fwupd','irqbalance','keyboard-setup','lm-sensors','lvm2-monitor','modemmanager','multipathd','named','networkd-dispatcher','networking','networkmanager','networkmanager-dispatcher','networkmanager-wait-online','packagekit','polkit','postfix','qemu-guest-agent','resolvconf','rsyslog','rtkit-daemon','smartmontools','snapd','ssh','systemd-logind','udev','udisks2','unattended-upgrades','unbound','user','wpa_supplicant'}
        packs={'Docker':('docker-ce','docker.io'),'UniFi Network':('unifi',),'UniFi OS':('unifi-core',),'Proxmox':('pve-manager',),'Jellyfin':('jellyfin',),'Plex':('plexmediaserver',),'Sonarr':('sonarr',),'Radarr':('radarr',)}
        comm_label={'dockerd':'Docker','docker-proxy':'Docker','jellyfin':'Jellyfin','Plex Media Serv':'Plex','sonarr':'Sonarr','radarr':'Radarr','pveproxy':'Proxmox','pvedaemon':'Proxmox','pvestatd':'Proxmox'}
        index={}
        for (pkg,arch),ver in installed.items():
            cand=newer.get((pkg,arch),'')
            prev=index.get(pkg)
            if prev is None or (cand and not prev[1]):index[pkg]=(ver,cand)
        def version(names):
            for pkg in names:
                if pkg in index:return pkg,index[pkg][0],index[pkg][1]
            return '','',''
        found={}
        for unit in units:
            base=unit.split('@',1)[0]
            folded=base.casefold()
            if folded.startswith('systemd-') or folded.startswith('uos') or 'getty' in folded or 'fpm' in folded or folded in noise or unit.casefold() in noise:continue
            if base.startswith('pve') or base in ('spiceproxy','pvedaemon','pveproxy','pvestatd'):
                label,names='Proxmox',packs['Proxmox']
            elif base in ('docker',):label,names='Docker',packs['Docker']
            elif base in ('unifi-core',):label,names='UniFi OS',packs['UniFi OS']
            elif base in ('unifi',):label,names='UniFi Network',packs['UniFi Network']
            elif base in ('jellyfin','plexmediaserver','sonarr','radarr'):
                label={'jellyfin':'Jellyfin','plexmediaserver':'Plex','sonarr':'Sonarr','radarr':'Radarr'}[base]
                names=packs[label]
            else:
                label=' '.join(part.capitalize() for part in re.split(r'[._-]+',base) if part)[:40]
                names=(base,)
            if label and label not in found:found[label]=(names,base)
        for comm in comms:
            label=comm_label.get(comm)
            if label and label not in found:found[label]=(packs[label],'')
        for cmd in cmdlines:
            low=cmd.lower()
            if 'unifi-core' in low or 'unifi_os' in low:label='UniFi OS'
            elif '/usr/lib/unifi' in low or 'ubnt-unifi' in low or '/unifi/lib' in low:label='UniFi Network'
            elif 'jellyfin' in low:label='Jellyfin'
            elif 'plex media serv' in low:label='Plex'
            elif 'sonarr.dll' in low or '/sonarr/' in low:label='Sonarr'
            elif 'radarr.dll' in low or '/radarr/' in low:label='Radarr'
            else:continue
            if label not in found:found[label]=(packs[label],'')
        programs=[]
        for label in sorted(found,key=str.casefold):
            names,fallback=found[label]
            pkg,ver,cand=version(tuple(names)+(fallback,) if fallback else names)
            if not ver and not cand:continue
            programs.append([label,pkg,ver,cand])
            if len(programs)>=40:break
        return programs
    units=[]
    try:
        for line in query('/usr/bin/systemctl','list-units','--type=service','--state=running','--no-legend','--plain','--no-pager').splitlines():
            name=line.split(None,1)[0] if line.split() else ''
            if name.endswith('.service'):units.append(name[:-8])
    except (OSError,subprocess.SubprocessError):pass
    comms=[]
    cmds=[]
    try:ids=os.listdir('/proc')
    except OSError:ids=[]
    for pid in ids:
        if not pid.isdigit():continue
        try:comms.append(Path('/proc/'+pid+'/comm').read_bytes().split(b'\\n',1)[0].decode('utf-8','replace'))
        except OSError:continue
        try:cmds.append(Path('/proc/'+pid+'/cmdline').read_bytes().replace(b'\\x00',b' ').decode('utf-8','replace'))
        except OSError:pass
    running_programs=scan_programs(units,comms,cmds,installed,newer)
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
          packages=rows,programs=running_programs,warning=warning),separators=(',',':')))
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
    print('programs-v1')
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
OLD_RULE=f'{USER} ALL=(root) NOPASSWD: {RUN} check, {RUN} upgrade\n'
NEW_RULE=OLD_RULE.rstrip()+f', {RUN} cleanup\n'
HELPER_ACTIONS={'check','upgrade','cleanup'}
def managed_sudoers(text):
    # Missing file, the current rule, or an older rule that only allows aptcheck-run.
    if text is None or text in (OLD_RULE,NEW_RULE):return True
    if not text.endswith('\n') or '\n' in text[:-1]:return False
    prefix=f'{USER} ALL=(root) NOPASSWD: '
    if not text.startswith(prefix):return False
    seen=set()
    for part in text[len(prefix):-1].split(','):
        command,sep,action=part.strip().rpartition(' ')
        if not sep or command!=RUN or action not in HELPER_ACTIONS or action in seen:return False
        seen.add(action)
    return bool(seen)
def managed_key_line(text):
    # None means the key file is absent. One restricted Ed25519 line, with an optional short comment.
    if text is None:return True
    if not text.endswith('\n'):return False
    lines=text.splitlines()
    if len(lines)!=1:return False
    prefix='restrict,command="gateway" ssh-ed25519 '
    if not lines[0].startswith(prefix):return False
    keypart,_,comment=lines[0][len(prefix):].partition(' ')
    if not re.fullmatch(r'[A-Za-z0-9+/]+=*',keypart):return False
    return not comment or bool(re.fullmatch(r'[A-Za-z0-9_.:@+-]+',comment))
def plan_owned_tree(root):
    # Lists one real directory. A symlink is recorded for unlinking and is not followed.
    root=P(root)
    if os.path.islink(root):raise OSError('refusing a symlink')
    expected=os.path.realpath(root)
    if P(expected).parent==P(expected):raise OSError('refusing the root directory')
    root_dev=os.lstat(root).st_dev
    def inside(path):
        try:return os.path.commonpath([os.path.realpath(path),expected])==expected
        except ValueError:return False
    if not inside(root) or os.lstat(root).st_dev!=root_dev:raise OSError('path escaped the helper folder')
    files=[]
    dirs=[]
    for dirpath,dirnames,filenames in os.walk(root,topdown=True,followlinks=False):
        if not inside(dirpath) or os.lstat(dirpath).st_dev!=root_dev:raise OSError('path escaped the helper folder')
        kept=[]
        for name in dirnames:
            item=os.path.join(dirpath,name)
            if os.path.islink(item):
                files.append(item)
                continue
            if not inside(item) or os.lstat(item).st_dev!=root_dev:raise OSError('path escaped the helper folder')
            kept.append(name)
            dirs.append(item)
        dirnames[:]=kept
        for name in filenames:
            item=os.path.join(dirpath,name)
            if os.path.islink(item):
                files.append(item)
                continue
            st=os.lstat(item)
            if st.st_dev!=root_dev or not inside(item) or stat.S_ISDIR(st.st_mode):
                raise OSError('refusing a special file in the helper folder')
            files.append(item)
    dirs.sort(key=lambda path:path.count(os.sep),reverse=True)
    return files,dirs,root_dev
def remove_owned_tree(root):
    root=P(root)
    if not os.path.lexists(root):return
    files,dirs,root_dev=plan_owned_tree(root)
    for item in files:
        if not os.path.lexists(item):continue
        if not os.path.islink(item):
            st=os.lstat(item)
            if st.st_dev!=root_dev or stat.S_ISDIR(st.st_mode):raise OSError('refusing a path outside the helper folder')
        os.unlink(item)
    for item in dirs:
        if not os.path.lexists(item):continue
        if os.path.islink(item):
            os.unlink(item)
            continue
        if os.lstat(item).st_dev!=root_dev:raise OSError('refusing a path outside the helper folder')
        os.rmdir(item)
    if os.path.islink(root) or os.lstat(root).st_dev!=root_dev:raise OSError('refusing a path outside the helper folder')
    os.rmdir(root)
def remove_mail_spool(uid):
    allowed={0}
    if uid:allowed.add(uid)
    for path in (P('/var/mail')/USER,P('/var/spool/mail')/USER):
        if not os.path.lexists(path) or os.path.islink(path):continue
        st=os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_uid not in allowed:continue
        os.remove(path)
def removal_refusal(account,sudoers,auth,unsafe):
    # account is None or (home, shell, uid). unsafe names paths that are not the expected root-owned file or directory.
    if account is None:
        return 'absent' if sudoers is None and auth is None and not unsafe else 'Unrecognized installation files. No changes made.'
    home,shell,uid=account
    # passwd stores a POSIX path; str(Path) on Windows is not that path
    if home!=HOME.as_posix() or shell!=SHELL or not uid:
        return 'Unrecognized account. No changes made.'
    if unsafe:return 'Unsafe installation path. No changes made.'
    if not managed_sudoers(sudoers):return 'Custom permissions found. No changes made.'
    if not managed_key_line(auth):return 'Custom key found. No changes made.'
    return ''
def orphan_refusal(paths,sudoers,auth,home_link,home_real):
    # The account is already gone. Missing managed files are fine. Anything else stays untouched.
    if all(value=='missing' for value in paths.values()):return 'absent'
    for name,value in paths.items():
        if value=='missing':continue
        if value!=('dir' if name in ('home','ssh') else 'file'):
            return 'Unrecognized installation files. No changes made.'
    if not managed_sudoers(sudoers) or not managed_key_line(auth):
        return 'Unrecognized installation files. No changes made.'
    if paths.get('home')!='missing' and (home_link or home_real!=HOME.as_posix()):
        return 'Unrecognized installation files. No changes made.'
    return ''
def remove_managed():
    import pwd
    try:account=pwd.getpwnam(USER)
    except KeyError:account=None
    info=None if account is None else (account.pw_dir,account.pw_shell,account.pw_uid)
    uid=None if account is None else account.pw_uid
    def kind(path):
        path=P(path)
        if not os.path.lexists(path):return 'missing'
        if path.is_symlink() or not path.exists():return 'unsafe'
        st=path.stat()
        if st.st_uid or st.st_mode & 0o022:return 'unsafe'
        return 'dir' if path.is_dir() and not path.is_file() else 'file' if path.is_file() else 'unsafe'
    paths={'home':kind(HOME),'ssh':kind(HOME/'.ssh'),'auth':kind(HOME/'.ssh/authorized_keys'),
           'shell':kind(SHELL),'run':kind(RUN),'rule':kind('/etc/sudoers.d/aptcheck')}
    rule=P('/etc/sudoers.d/aptcheck')
    auth_path=HOME/'.ssh/authorized_keys'
    sudoers=rule.read_text() if paths['rule']=='file' else None
    auth=auth_path.read_text() if paths['auth']=='file' else None
    if info is None:
        home_real=os.path.realpath(HOME) if os.path.lexists(HOME) and not os.path.islink(HOME) else ''
        reason=orphan_refusal(paths,sudoers,auth,os.path.islink(HOME),home_real)
    else:
        unsafe=[name for name,value in paths.items()
                if not (name in ('shell','run') and value=='missing')
                and value!=('dir' if name in ('home','ssh') else 'file')]
        reason=removal_refusal(info,sudoers,auth,unsafe)
    if reason=='absent':
        print('Helper already absent.')
        return
    if reason:sys.exit(reason)
    if os.path.lexists(HOME):
        if os.path.islink(HOME) or os.path.realpath(HOME)!=HOME.as_posix():
            sys.exit('Unsafe installation path. No changes made.')
        try:plan_owned_tree(HOME)
        except OSError:sys.exit('Unsafe installation path. No changes made.')
    if info is not None:
        try:run('userdel',USER)
        except sp.CalledProcessError:sys.exit('Could not remove the aptcheck user. No files were deleted.')
    try:
        for path in (rule,P(SHELL),P(RUN)):
            if not os.path.lexists(path):continue
            if os.path.islink(path) or not os.path.isfile(path):raise OSError('refusing to delete a redirected helper file')
            os.remove(path)
        if os.path.lexists(HOME):remove_owned_tree(HOME)
        remove_mail_spool(uid)
        try:run('groupdel',USER)
        except (sp.CalledProcessError,OSError):pass
    except OSError as exc:
        detail=str(exc) or type(exc).__name__
        if info is None:sys.exit('A helper file could not be deleted: '+detail)
        sys.exit('The aptcheck user was removed, but a helper file could not be deleted: '+detail)
    print('Removed the aptcheck user, helper scripts, and /var/lib/aptcheck.')
def run(*args):
    sp.run(args, check=True)
def main():
    if os.geteuid() or len(sys.argv)!=2:
        sys.exit('Use sudo /usr/bin/python3 -I install.py public-key.pub')
    if sys.argv[1]=='--remove':
        remove_managed()
        return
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












