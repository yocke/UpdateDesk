import tkinter as tk
from tkinter import ttk, messagebox as msg, simpledialog, filedialog
import ast, base64, contextlib, hashlib, json, os, queue, re, secrets, shutil, socket
import subprocess as sp, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
APP_DIR = Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parent)) if getattr(sys, 'frozen', False) else Path(__file__).resolve().parent
sys.path.insert(0, str(APP_DIR/'vendor'))
sys.path.insert(1, str(APP_DIR))
from local_store import restrict_folder, restrict_file, load_servers, save_servers, _valid_servers, server_disabled
from local_vault import protect
import paramiko
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
base = Path.home()/'.ssh'/'updatedesk'
key = base/'identity'
config = base/'servers.dpapi'
legacy_config = base/'servers.json'
github_token_path = base/'github.dpapi'
def _keygen_path():
    # The installed program carries ssh-keygen. A source run still uses Windows OpenSSH.
    bundled=APP_DIR/'ssh-keygen.exe'
    if getattr(sys,'frozen',False) and bundled.is_file():return bundled
    return Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32'/'OpenSSH'/'ssh-keygen.exe'
SSH_KEYGEN = _keygen_path()
MAX_OUTPUT = 16_000_000
VERSION = '1.1.6'
RELEASE_PUBLIC='2d8a6bfddf3ad2ba00005ef9646134b30367277ee785f981d7e5b11240523d89'
BLACK,INK,FIELD,ACCENT='#000000','#f3f3f3','#141414','#1f6f6a'
BACKUP_MAGIC = b'UDBK1'
events = queue.Queue()
list_revealed=True
table=None
off_button=None
cell_colors=False
def execute(args):
    if not SSH_KEYGEN.is_file():raise RuntimeError('Windows OpenSSH key tool was not found at '+str(SSH_KEYGEN))
    return sp.run(args,cwd=SSH_KEYGEN.parent,capture_output=True,text=True,encoding='utf8',
                  errors='replace',creationflags=sp.CREATE_NO_WINDOW)
def write(text):
    log.configure(state='normal')
    log.insert('end',text+'\n')
    log.see('end')
    log.configure(state='disabled')
def save():
    save_servers(config, servers)
def endpoint(value):
    host,sep,number=value.strip().lower().partition(':')
    port=int(number) if sep else 22
    if not re.fullmatch('[a-z0-9][a-z0-9.-]*',host) or not 1<=port<=65535:raise ValueError()
    return host,port

def known_host_keys(host,port):
    lookup=host if port==22 else f'[{host}]:{port}'
    known=base.parent/'known_hosts'
    normal,revoked=set(),set()
    if not known.exists():return normal,revoked
    if not known.is_file():raise RuntimeError('Windows known_hosts is not a file: '+str(known))
    result=execute([str(SSH_KEYGEN),'-F',lookup,'-f',str(known)])
    if result.returncode not in (0,1) or (result.returncode==1 and result.stderr.strip()):
        detail=result.stderr.strip() or f'exit {result.returncode}'
        raise RuntimeError('Could not check Windows known_hosts: '+detail)
    for raw in result.stdout.splitlines():
        parts=raw.split()
        if not parts or parts[0].startswith('#'):continue
        if parts[0]=='@revoked':
            if len(parts)>=4 and parts[2]=='ssh-ed25519':revoked.add(parts[3])
        elif parts[0].startswith('@'):continue
        elif len(parts)>=3 and parts[1]=='ssh-ed25519':normal.add(parts[2])
    return normal,revoked

def trusted(host,port):
    normal,revoked=known_host_keys(host,port)
    matches=normal-revoked
    return matches.pop() if len(matches)==1 else ''

def reject_revoked(host,port,key_base64):
    _,revoked=known_host_keys(host,port)
    if key_base64 in revoked:
        raise RuntimeError('Host key is revoked in Windows known_hosts. Ask the administrator to verify the server or remove the stale revocation.')

def public_key_base64():
    pub=base/'identity.pub'
    try:parts=pub.read_text(encoding='ascii').split()
    except Exception as exc:raise RuntimeError('Could not read the local public key: '+(str(exc) or type(exc).__name__)) from exc
    if len(parts)<2 or parts[0]!='ssh-ed25519' or not re.fullmatch(r'[A-Za-z0-9+/]+=*',parts[1]):
        raise RuntimeError('Incomplete or invalid identity.pub. Check '+str(pub))
    return parts[1]

def client_pin(pin):
    if not pin:return False
    try:return secrets.compare_digest(public_key_base64().encode('ascii'),pin.encode('ascii'))
    except (RuntimeError,UnicodeEncodeError):return False

import ipaddress
sort_field='name'
descending=False

def alias_for(name):
    row=servers.get(name,[])
    return row[3] if len(row)>3 else ''

def server_off(name):
    return server_disabled(servers.get(name))

def shown_name(name):
    label=alias_for(name) or servers[name][0]
    if server_off(name):return label+' · off'
    return label

def order_key(name):
    host,port=servers[name][:2]
    try: address=(0,int(ipaddress.IPv4Address(host)),port)
    except ValueError: address=(1,host.casefold(),port)
    if sort_field=='ip':return address
    return ((alias_for(name) or host).casefold(),address)

def sort_table(field=None):
    global sort_field,descending
    if field:
        descending=not descending if field==sort_field else False
        sort_field=field
    for col,label in [('name','Name'),('ip','IP / Host')]:
        suffix=(' ▼' if descending else ' ▲') if col==sort_field else ''
        table.heading(col,text=label+suffix)
    for i,name in enumerate(sorted(table.get_children(),key=order_key,reverse=descending)):
        table.move(name,'',i)

def reveal_servers():
    global list_revealed
    if list_revealed or table is None:return
    list_revealed=True
    for name in list(servers):
        if not table.exists(name):show_server(name,'Unchecked')
    sort_table()

def _note_unlock():
    if threading.current_thread() is threading.main_thread():reveal_servers()

def show_server(name,state):
    if not list_revealed:return
    if server_off(name) and state=='Unchecked':state='Off'
    os_label=table.set(name,'os') if table.exists(name) else 'Unknown'
    helper=table.set(name,'helper') if table.exists(name) and state!='Unchecked' else 'Unchecked'
    cleanup=table.set(name,'cleanup') if table.exists(name) and state!='Unchecked' else 'Unchecked'
    if state=='Unchecked':
        program_cache.pop(name,None)
        programs='Unchecked'
    else:
        programs=program_cache.get(name) or (table.set(name,'programs') if table.exists(name) else 'Unchecked')
    values=(shown_name(name),name,os_label,helper,cleanup,programs,state)
    if table.exists(name):table.item(name,values=values)
    else:table.insert('','end',iid=name,values=values)
    for col in ('os','helper','cleanup','programs','status'):color_cell(name,col)

def admin_for(name):
    row=servers.get(name,[])
    return row[4] if len(row)>4 else ''

def valid_admin(user):
    return bool(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]*',user))

class AdminDialog(simpledialog.Dialog):
    def __init__(self,names):
        self.names=names
        super().__init__(root,'Update setup on all servers')
    def body(self,parent):
        ttk.Label(parent,text='Administrator accounts',font=('Segoe UI',13,'bold')).pack(anchor='w')
        ttk.Label(parent,text='Enter usernames only. Blank rows are skipped. Passwords are never saved.').pack(anchor='w',pady=6)
        panel=ttk.Frame(parent)
        panel.pack(fill='both',expand=True)
        canvas=tk.Canvas(panel,highlightthickness=0,bg=BLACK,highlightbackground=BLACK)
        scrollbar=ttk.Scrollbar(panel,command=canvas.yview)
        scrollbar.pack(side='right',fill='y')
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side='left',fill='both',expand=True)
        rows=ttk.Frame(canvas)
        canvas.create_window(0,0,anchor='nw',window=rows)
        for col,title in enumerate(('Name','IP / Host','Admin username')):
            ttk.Label(rows,text=title,font=('Segoe UI',10,'bold')).grid(row=0,column=col,sticky='w',padx=6,pady=4)
        self.fields={}
        for i,name in enumerate(self.names,1):
            ttk.Label(rows,text=alias_for(name) or '-',width=21).grid(row=i,column=0,sticky='w',padx=6)
            ttk.Label(rows,text=name,wraplength=230).grid(row=i,column=1,sticky='w',padx=6)
            field=ttk.Entry(rows,width=24)
            field.insert(0,admin_for(name))
            field.grid(row=i,column=2,padx=6,pady=4)
            self.fields[name]=field
        rows.update_idletasks()
        h=rows.winfo_reqheight()
        canvas.configure(width=rows.winfo_reqwidth(),height=min(h,350),scrollregion=canvas.bbox('all'))
        def reveal(event):
            y=event.widget.winfo_y()
            if y<canvas.canvasy(0) or y+event.widget.winfo_height()>canvas.canvasy(canvas.winfo_height()):
                canvas.yview_moveto(max(0,y-30)/h)
        for field in self.fields.values():field.bind('<FocusIn>',reveal)
        ttk.Label(parent,text='OK saves these usernames locally and runs setup using sudo where needed.\nMatching scripts are skipped. Changed managed scripts are replaced. No packages will be installed or removed.').pack(anchor='w',pady=8)
        return next(iter(self.fields.values()))
    def validate(self):
        accounts={}
        for name,field in self.fields.items():
            user=field.get().strip()
            if not user:continue
            if not valid_admin(user):
                msg.showerror('Invalid username',f'{name} needs a username without @host.',parent=self)
                field.focus_set()
                return False
            accounts[name]=user
        if not accounts:
            msg.showinfo('No accounts','Enter at least one administrator username.',parent=self)
            return False
        self.accounts=accounts
        return True
    def apply(self):
        self.result=self.accounts


class ServerDialog(simpledialog.Dialog):
    def __init__(self,title,address='',alias='',pin=None,admin=''):
        self.admin=admin
        self.address,self.alias,self.pin=address,alias,pin
        super().__init__(root,title)
    def body(self,parent):
        self.fields=[]
        labels=[('Administrator login (alex@host or alex@host:2222)' if self.pin is None else 'Hostname or IP address (optional :port)',self.address),('Alias (optional)',self.alias)]
        if self.pin is not None:labels.extend([('Verified SSH host key',self.pin),('Administrator username (optional)',self.admin)])
        for label,value in labels:
            ttk.Label(parent,text=label).pack(anchor='w',pady=(8,2))
            entry=ttk.Entry(parent,width=56)
            entry.pack(fill='x')
            entry.insert(0,value)
            self.fields.append(entry)
        return self.fields[1] if self.pin is not None else self.fields[0]
    def apply(self):
        self.result=[field.get().strip() for field in self.fields]

def edit_server():
    selected=table.selection()
    if len(selected)!=1:return msg.showinfo('Edit server','Select one server first.')
    old=selected[0]
    previous=servers[old][2]
    try:normal,revoked=known_host_keys(*servers[old][:2])
    except Exception as exc:return msg.showerror('Could not check known_hosts',str(exc) or type(exc).__name__)
    if previous and previous in revoked:
        return msg.showerror('Host key revoked','The saved host key is revoked in Windows known_hosts. Verify the server before editing.')
    if client_pin(previous):
        matches=normal-revoked
        previous=matches.pop() if len(matches)==1 else ''
    result=ServerDialog('Edit server',old,alias_for(old),'ssh-ed25519 '+previous,admin_for(old)).result
    if not result:return
    value,alias,pin,user=result
    if user and not valid_admin(user):return msg.showerror('Invalid username','Enter the username only.')
    try:host,port=endpoint(value)
    except ValueError:return msg.showerror('Invalid address','Use host or host:port.')
    name=f'{host}:{port}'
    if name!=old and name in servers:return msg.showerror('Already saved','Select this entry and click Edit.')
    parts=pin.split()
    if len(parts)<2 or parts[0]!='ssh-ed25519' or not re.fullmatch('[A-Za-z0-9+/]+=*',parts[1]) or client_pin(parts[1]):
        return msg.showerror('Invalid key','Use the verified server Ed25519 host public key.')
    try:_,revoked=known_host_keys(host,port)
    except Exception as exc:return msg.showerror('Could not check known_hosts',str(exc) or type(exc).__name__)
    if parts[1] in revoked:
        return msg.showerror('Host key revoked','That host key is revoked in Windows known_hosts.')
    state=table.set(old,'status') if servers[old][:3]==[host,port,parts[1]] else 'Unchecked'
    off=server_off(old)
    previous_servers=servers.copy()
    if old!=name:del servers[old]
    servers[name]=[host,port,parts[1],alias,user]
    if off:servers[name].append(True)
    try:save()
    except Exception as exc:
        servers.clear();servers.update(previous_servers)
        return msg.showerror('Could not save server',str(exc) or type(exc).__name__)
    if old!=name:table.delete(old)
    show_server(name,state)
    sort_table()
    table.selection_set(name)
    table.see(name)

def diagnose(code,out):
    if 'Host key verification failed' in out or 'REMOTE HOST IDENTIFICATION HAS CHANGED' in out:
        return 'Host key mismatch. Verify on the server before editing.'
    if 'Permission denied (' in out:return 'SSH login rejected. Check aptcheck installation and identity.pub.'
    if 'Connection refused' in out:return 'SSH refused. Check port and SSH service.'
    if 'timed out' in out.lower():return 'Timeout. Check server address, network and port.'
    if code==100:return 'APT failed. See package manager errors below.'
    if code==64:return 'Server rejected the command.'
    return f'Failed (exit {code}). See details below.'

def remove():
    names=[name for name in list(table.selection())
           if msg.askyesno('Forget server','Remove '+name+' from this PC? Remote access remains enabled.')]
    if not names:return
    previous={name:servers[name] for name in names if name in servers}
    for name in names:servers.pop(name,None)
    try:save()
    except Exception as exc:
        servers.update(previous)
        return msg.showerror('Could not forget server',str(exc) or type(exc).__name__)
    for name in names:
        if table.exists(name):table.delete(name)
_PASSPHRASE_TITLES=frozenset({
    'Unlock update key','Confirm update key','Protect update key',
    'Confirm passphrase','Update key','Restore backup'})

def _stick_to(window,parent):
    # A passphrase box is its own window, so it stays behind unless we move it with the program.
    try:
        if parent is None or not parent.winfo_exists() or not window.winfo_exists():return
        if parent.winfo_width()<50 or parent.winfo_height()<50:return
        width,height=window.winfo_reqwidth(),window.winfo_reqheight()
        x=parent.winfo_rootx()+max(0,(parent.winfo_width()-width)//2)
        y=parent.winfo_rooty()+max(0,(parent.winfo_height()-height)//2)
        window.geometry('+%d+%d'%(x,y))
    except Exception:
        return

class _FollowingString(simpledialog._QueryString):
    def body(self,master):
        entry=super().body(master)
        parent=self.parent
        def follow(event,window=self,owner=parent):
            if event.widget is not owner:return
            # The move is not finished when this event arrives, so wait one beat.
            if getattr(window,'_follow_wait',None):return
            def later(window=window,owner=owner):
                window._follow_wait=None
                _stick_to(window,owner)
            window._follow_wait=window.after_idle(later)
        self._follow=parent.bind('<Configure>',follow,add='+')
        self.after_idle(lambda window=self,owner=parent:_stick_to(window,owner))
        return entry
    def destroy(self):
        parent=getattr(self,'parent',None)
        token=getattr(self,'_follow',None)
        pending=getattr(self,'_follow_wait',None)
        if pending:
            with contextlib.suppress(Exception):self.after_cancel(pending)
        if parent is not None and token:
            with contextlib.suppress(Exception):parent.unbind('<Configure>',token)
        super().destroy()

def _ask_dialog(title,label,confirm=False,masked=True):
    if confirm:return msg.askyesno(title,label,default='no')
    if title in _PASSPHRASE_TITLES:
        return _FollowingString(title,label,show='*' if masked else None,parent=root).result
    return simpledialog.askstring(title,label,show='*' if masked else None)

def prompt(title,label,confirm=False,masked=True):
    if threading.current_thread() is threading.main_thread():
        value=_ask_dialog(title,label,confirm,masked)
    else:
        reply=queue.Queue()
        events.put(('prompt',title,label,confirm,masked,reply))
        value=reply.get()
    if value is None or value is False:raise RuntimeError('Cancelled.')
    return value

def report(line):
    events.put(('log',line))

_master_key=None
_master_busy=False
_key_users=0
_key_lock=threading.Lock()

def retain_master_key():
    global _key_users
    with _key_lock:_key_users+=1

def release_master_key():
    # The passphrase is typed once when the program opens. Later work reuses that unlock.
    global _key_users
    with _key_lock:
        _key_users=max(0,_key_users-1)

def drop_unused_key():
    # Only a key that does not match its public file is forgotten. A finished check is not.
    global _master_key
    with _key_lock:
        if _key_users==0:_master_key=None

@contextlib.contextmanager
def _key_operation():
    global _master_busy
    if threading.current_thread() is not threading.main_thread():
        raise RuntimeError('Update key is locked. Start the operation from the main window to unlock it.')
    if _master_busy:raise RuntimeError('An SSH key operation is already in progress.')
    _master_busy=True
    try:yield
    finally:_master_busy=False

def new_passphrase(label):
    first=prompt('Protect update key',label+'\nUse at least 8 non-space characters. This passphrase cannot be recovered.',masked=True)
    if len(''.join(first.split()))<8:
        raise RuntimeError('Use a passphrase with at least 8 non-space characters.')
    for attempt in range(3):
        second=prompt('Confirm passphrase','Enter the same passphrase again.' if attempt==0 else 'Passphrases did not match. Enter the same passphrase again.',masked=True)
        if secrets.compare_digest(first.encode('utf-8'),second.encode('utf-8')):return first
    raise RuntimeError('Passphrases did not match. Try again.')

def _replace_file(source,target):
    for attempt in range(3):
        try:
            os.replace(source,target)
            return
        except PermissionError:
            if attempt==2:raise
            time.sleep(0.1*(attempt+1))

def _publish_new_file(source,target):
    for attempt in range(3):
        if target.exists():raise RuntimeError('Local key files already exist.')
        try:
            if os.name=='nt':os.rename(source,target)
            else:os.link(source,target)
            return
        except FileExistsError as exc:
            raise RuntimeError('Local key files already exist.') from exc
        except PermissionError:
            if attempt==2:raise
            time.sleep(0.1*(attempt+1))

def _write_private_temp(temp,pem):
    restrict_folder(base)
    with open(temp,'wb') as handle:
        handle.write(pem)
        handle.flush()
        os.fsync(handle.fileno())
    restrict_folder(base)

def _verify_encrypted_key(path,passphrase,expected):
    loaded=paramiko.Ed25519Key.from_private_key_file(str(path),password=passphrase)
    if loaded.get_base64()!=expected:raise RuntimeError('Encrypted key verification failed.')
    try:
        paramiko.Ed25519Key.from_private_key_file(str(path))
        raise RuntimeError('New key file is not passphrase-protected.')
    except paramiko.PasswordRequiredException:pass
    return loaded

def _encrypt_identity(private,passphrase):
    pem=serialization.load_ssh_private_key(key.read_bytes(),password=None)
    if not isinstance(pem,Ed25519PrivateKey):raise RuntimeError('The local update key is not an Ed25519 key.')
    pub=pem.public_key().public_bytes(serialization.Encoding.OpenSSH,serialization.PublicFormat.OpenSSH).decode('ascii')
    if not secrets.compare_digest(pub.split()[1].encode('ascii'),private.get_base64().encode('ascii')):
        raise RuntimeError('The local update key could not be verified.')
    data=pem.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.OpenSSH,
                           serialization.BestAvailableEncryption(passphrase.encode('utf-8')))
    temp=base/f'identity.{secrets.token_hex(8)}.tmp'
    try:
        _write_private_temp(temp,data)
        _verify_encrypted_key(temp,passphrase,private.get_base64())
        _replace_file(temp,key)
    finally:
        with contextlib.suppress(OSError):temp.unlink()
    return _verify_encrypted_key(key,passphrase,private.get_base64())

def create_master_key():
    global _master_key
    with _key_operation():
        if key.exists() or (base/'identity.pub').exists():raise RuntimeError('Local key files already exist.')
        passphrase=new_passphrase('Choose a passphrase for the new local update key.')
        pem=Ed25519PrivateKey.generate()
        pub=pem.public_key().public_bytes(serialization.Encoding.OpenSSH,serialization.PublicFormat.OpenSSH).decode('ascii')
        data=pem.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.OpenSSH,
                               serialization.BestAvailableEncryption(passphrase.encode('utf-8')))
        temp_key=base/f'identity.{secrets.token_hex(8)}.tmp'
        temp_pub=base/f'identity.pub.{secrets.token_hex(8)}.tmp'
        written_key=False
        try:
            _write_private_temp(temp_key,data)
            temp_pub.write_text(pub+'\n',encoding='ascii')
            restrict_folder(base)
            loaded=_verify_encrypted_key(temp_key,passphrase,pub.split()[1])
            _publish_new_file(temp_key,key);written_key=True
            _publish_new_file(temp_pub,base/'identity.pub')
        except Exception:
            if written_key:
                with contextlib.suppress(OSError):key.unlink()
            raise
        finally:
            for temp in (temp_key,temp_pub):
                with contextlib.suppress(OSError):temp.unlink()
        _master_key=loaded
        _note_unlock()
        return loaded

def get_master_key():
    global _master_key
    cached=_master_key
    if cached is not None:
        _note_unlock()
        return cached
    with _key_operation():
        if _master_key is not None:
            _note_unlock()
            return _master_key
        if not key.is_file():raise RuntimeError('SSH key missing at '+str(key))
        try:restrict_folder(base)
        except Exception as exc:
            raise RuntimeError('Could not secure the settings folder: '+(str(exc) or type(exc).__name__)) from exc
        try:
            private=paramiko.Ed25519Key.from_private_key_file(str(key))
        except paramiko.PasswordRequiredException:
            private=None
        except Exception as exc:
            raise RuntimeError('Could not read the local update key: '+(str(exc) or type(exc).__name__)) from exc
        expected=public_key_base64()
        if private is not None:
            if private.get_name()!='ssh-ed25519' or not secrets.compare_digest(
                    expected.encode('ascii'),private.get_base64().encode('ascii')):
                raise RuntimeError('Key mismatch: identity.pub does not match identity. Restore the matching public key or re-enroll servers.')
            passphrase=new_passphrase('Choose a passphrase to protect the existing local update key. Existing server enrolments keep working.')
            try:private=_encrypt_identity(private,passphrase)
            except Exception as exc:
                reason=str(exc) or type(exc).__name__
                raise RuntimeError('Could not protect the local update key. '+reason) from exc
        else:
            for attempt in range(3):
                try:
                    passphrase=prompt('Unlock update key','Enter the passphrase for the update key.'+('. Wrong passphrase, try again.' if attempt else ''),masked=True)
                except RuntimeError as exc:
                    if str(exc)=='Cancelled.':raise RuntimeError('Update key is locked.') from None
                    raise
                try:
                    private=paramiko.Ed25519Key.from_private_key_file(str(key),password=passphrase)
                    break
                except paramiko.SSHException:
                    if private is None and attempt==2:raise RuntimeError('Could not unlock the update key. Check the passphrase and try again.') from None
            if private is None:raise RuntimeError('Could not unlock the update key.')
            if private.get_name()!='ssh-ed25519' or not secrets.compare_digest(
                    expected.encode('ascii'),private.get_base64().encode('ascii')):
                raise RuntimeError('Key mismatch: identity.pub does not match identity. Restore the matching public key or re-enroll servers.')
        _master_key=private
        _note_unlock()
        return private

class BackupKeyError(Exception):
    pass

def _backup_key(passphrase,salt):
    # n=16384 keeps a backup click quick. Raise it if guessing this passphrase becomes realistic.
    return hashlib.scrypt(passphrase.encode('utf-8'),salt=salt,n=2**14,r=8,p=1,dklen=32)

def seal_backup(passphrase,identity,public,restored):
    parts=public.split()
    if (not isinstance(identity,(bytes,bytearray)) or not bytes(identity).startswith(b'-----BEGIN OPENSSH PRIVATE KEY-----')
            or len(parts)<2 or parts[0]!='ssh-ed25519' or not re.fullmatch(r'[A-Za-z0-9+/]+=*',parts[1])
            or not _valid_servers(restored)):
        raise RuntimeError('Could not read the local update key or server list.')
    payload=json.dumps({'v':1,'identity':bytes(identity).decode('ascii'),'public':public.strip(),'servers':restored},separators=(',',':')).encode('utf-8')
    salt,nonce=secrets.token_bytes(16),secrets.token_bytes(12)
    sealed=AESGCM(_backup_key(passphrase,salt)).encrypt(nonce,payload,BACKUP_MAGIC)
    return BACKUP_MAGIC+salt+nonce+sealed

def open_backup(passphrase,blob):
    if not isinstance(blob,(bytes,bytearray)) or len(blob)>2_000_000 or not blob.startswith(BACKUP_MAGIC) or len(blob)<5+16+12+16:
        raise RuntimeError('This is not an UpdateDesk backup.')
    salt,nonce,sealed=bytes(blob[5:21]),bytes(blob[21:33]),bytes(blob[33:])
    try:raw=AESGCM(_backup_key(passphrase,salt)).decrypt(nonce,sealed,BACKUP_MAGIC)
    except InvalidTag as exc:raise BackupKeyError('Could not open the backup. Check the passphrase.') from exc
    except Exception as exc:raise RuntimeError('Could not open the backup.') from exc
    try:
        data=json.loads(raw)
        if not isinstance(data,dict) or data.get('v')!=1:raise ValueError
        identity,public,restored=data['identity'].encode('ascii'),data['public'],data['servers']
    except Exception as exc:
        raise RuntimeError('This backup could not be read.') from exc
    if not identity.startswith(b'-----BEGIN OPENSSH PRIVATE KEY-----') or not isinstance(public,str) or not _valid_servers(restored):
        raise RuntimeError('This backup could not be read.')
    return identity,public,restored

def _in_settings(path):
    try:Path(path).resolve().relative_to(base.resolve())
    except ValueError:return False
    return True

def _restore_bytes(path,data):
    if data is None:
        if path.is_file():path.unlink()
        return
    temp=path.with_name(path.name+'.'+secrets.token_hex(4)+'.tmp')
    try:
        with open(temp,'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp,path)
    finally:
        with contextlib.suppress(OSError):temp.unlink()

def _move_into_place(temp,target):
    if target.exists():_replace_file(temp,target)
    else:_publish_new_file(temp,target)

def _passphrase_for_backup(purpose):
    try:paramiko.Ed25519Key.from_private_key_file(str(key))
    except paramiko.PasswordRequiredException:pass
    except Exception as exc:
        raise RuntimeError('Could not read the local update key: '+(str(exc) or type(exc).__name__)) from exc
    else:raise RuntimeError('Protect the update key with a passphrase before '+purpose+'.')
    expected=public_key_base64()
    for attempt in range(3):
        try:passphrase=prompt('Update key','Enter the update-key passphrase to '+purpose+('. Wrong passphrase, try again.' if attempt else ''),masked=True)
        except RuntimeError as exc:
            if str(exc)=='Cancelled.':raise RuntimeError('Cancelled.') from None
            raise
        try:private=paramiko.Ed25519Key.from_private_key_file(str(key),password=passphrase)
        except paramiko.SSHException:private=None
        if private is not None and private.get_name()=='ssh-ed25519' and secrets.compare_digest(private.get_base64().encode('ascii'),expected.encode('ascii')):
            return passphrase
        if attempt==2:raise RuntimeError('Could not unlock the update key. Check the passphrase and try again.')
    raise RuntimeError('Could not unlock the update key.')

def apply_backup(identity,public,restored,passphrase):
    # Replace the local key and server list. The Windows lock on the server list is recreated on this PC.
    global _master_key
    if _key_users or _master_busy or reboots:
        raise RuntimeError('Wait until the current action finishes, then try again.')
    parts=public.split()
    if len(parts)<2 or parts[0]!='ssh-ed25519':raise RuntimeError('This backup does not contain a matching public key.')
    base.mkdir(parents=True,exist_ok=True)
    restrict_folder(base)
    temp_key=base/f'identity.{secrets.token_hex(8)}.tmp'
    temp_pub=base/f'identity.pub.{secrets.token_hex(8)}.tmp'
    try:
        _write_private_temp(temp_key,identity)
        temp_pub.write_text(public.strip()+'\n',encoding='ascii')
        restrict_folder(base)
        _verify_encrypted_key(temp_key,passphrase,parts[1])
        old_key=key.read_bytes() if key.is_file() else None
        old_pub=(base/'identity.pub').read_bytes() if (base/'identity.pub').is_file() else None
        old_cfg=config.read_bytes() if config.is_file() else None
        old_servers=dict(servers)
        try:
            _move_into_place(temp_key,key)
            _move_into_place(temp_pub,base/'identity.pub')
            save_servers(config,restored)
            if legacy_config.exists():
                if not legacy_config.is_file():raise RuntimeError('Old plain-text server list path is not a file: '+str(legacy_config)+'.')
                legacy_config.unlink()
            servers.clear()
            servers.update(restored)
            _master_key=None
            restrict_folder(base)
        except Exception as exc:
            try:
                _restore_bytes(key,old_key)
                _restore_bytes(base/'identity.pub',old_pub)
                _restore_bytes(config,old_cfg)
                restrict_folder(base)
            except Exception as back:
                raise RuntimeError('Could not restore the backup, and the previous key could not be put back. '+(str(back) or type(back).__name__)) from exc
            servers.clear()
            servers.update(old_servers)
            raise
    finally:
        for temp in (temp_key,temp_pub):
            with contextlib.suppress(OSError):temp.unlink()

def _busy_backup():
    if _key_users or _master_busy or reboots:
        msg.showerror('UpdateDesk','Wait until the current action finishes, then try again.')
        return True
    return False

def _refresh_restored():
    global list_revealed
    list_revealed=True
    for item in table.get_children():table.delete(item)
    for name in servers:show_server(name,'Unchecked')
    sort_table()
    refresh_controls()

def save_backup():
    if _busy_backup():return
    if not key.is_file() or not (base/'identity.pub').is_file():
        return msg.showerror('Save backup','There is no update key to back up yet. Add a server first.')
    try:passphrase=_passphrase_for_backup('save a backup')
    except RuntimeError as exc:
        if str(exc)=='Cancelled.':return
        return msg.showerror('Save backup',str(exc) or type(exc).__name__)
    docs=Path.home()/'Documents'
    path=filedialog.asksaveasfilename(parent=root,title='Save UpdateDesk backup',defaultextension='.udbackup',
        filetypes=[('UpdateDesk backup','*.udbackup')],initialdir=str(docs if docs.is_dir() else Path.home()),
        initialfile='UpdateDesk-backup.udbackup')
    if not path:return
    if _in_settings(path):
        return msg.showerror('Save backup','Save the backup outside the UpdateDesk settings folder.')
    try:
        blob=seal_backup(passphrase,key.read_bytes(),(base/'identity.pub').read_text(encoding='ascii'),dict(servers))
        _restore_bytes(Path(path),blob)
    except Exception as exc:
        return msg.showerror('Save backup',str(exc) or type(exc).__name__)
    write('Backup saved. Keep this file and the update-key passphrase. Both are needed on another PC.')
    msg.showinfo('Save backup','Backup saved.\n\n'+path+'\n\nKeep the file somewhere safe. Restoring it asks for the same update-key passphrase.')

def restore_backup():
    if _busy_backup():return
    path=filedialog.askopenfilename(parent=root,title='Restore UpdateDesk backup',filetypes=[('UpdateDesk backup','*.udbackup'),('All files','*.*')])
    if not path:return
    try:blob=Path(path).read_bytes()
    except OSError as exc:
        return msg.showerror('Restore backup','Could not read the backup.\n'+(str(exc) or type(exc).__name__))
    data=None
    for attempt in range(3):
        try:passphrase=prompt('Restore backup','Enter the update-key passphrase for this backup.'+('. Wrong passphrase, try again.' if attempt else ''),masked=True)
        except RuntimeError as exc:
            if str(exc)=='Cancelled.':return
            return msg.showerror('Restore backup',str(exc) or type(exc).__name__)
        try:data=open_backup(passphrase,blob)
        except BackupKeyError:
            if attempt==2:return msg.showerror('Restore backup','Could not open the backup. Check the passphrase.')
            continue
        except RuntimeError as exc:
            return msg.showerror('Restore backup',str(exc) or type(exc).__name__)
        break
    if data is None:return
    have=key.exists() or (base/'identity.pub').exists() or config.exists() or legacy_config.exists() or bool(servers)
    if have and not msg.askyesno('Restore backup','This PC already has an UpdateDesk key or server list. Replace them with this backup?\n\nThe current key and server list on this PC will be replaced.',default='no'):
        return
    try:apply_backup(*data,passphrase)
    except Exception as exc:
        return msg.showerror('Restore backup',str(exc) or type(exc).__name__)
    _refresh_restored()
    write('Backup restored. The next check asks for the update-key passphrase.')
    msg.showinfo('Restore backup','Backup restored on this PC.\n\nThe next check asks for the update-key passphrase.')

@contextlib.contextmanager
def connect(host,port,pin):
    with socket.create_connection((host,port),timeout=12) as sock:
        with paramiko.Transport(sock) as transport:
            transport.get_security_options().key_types=('ssh-ed25519',)
            transport.start_client(timeout=20)
            remote=transport.get_remote_server_key()
            if remote.get_name()!='ssh-ed25519':raise RuntimeError('Unexpected host key type.')
            actual=remote.get_base64()
            reject_revoked(host,port,actual)
            if pin and not secrets.compare_digest(actual.encode('utf-8'),pin.encode('utf-8')):
                raise RuntimeError('Host key mismatch. Check the server fingerprint with the administrator.')
            transport.set_keepalive(20)
            yield transport,actual

def admin_auth(t,user,host):
    # Administrator SSH keys on this PC are not tried. The password is asked each time and never saved.
    # Each server gets three attempts. Cancel stops. A server that does not allow passwords is not retried.
    # The returned password is for one sudo try during setup. The caller drops it. It is not stored.
    for attempt in range(3):
        password=prompt('SSH login',f'SSH password for {user}@{host}'+('. Wrong password, try again.' if attempt else ''))
        try:t.auth_password(user,password,fallback=False)
        except paramiko.BadAuthenticationType as exc:
            raise RuntimeError('Administrator password was rejected.') from exc
        except paramiko.AuthenticationException:
            continue
        if t.is_authenticated():return password
    raise RuntimeError('Administrator password was rejected.')

MAX_SHOWN_LINE=4000
def shown(line):
    return line if len(line)<=MAX_SHOWN_LINE else line[:MAX_SHOWN_LINE]+' … [line truncated for display]'

def run_channel(t,cmd,label,sudo=False,progress_name=None,sudo_password=None):
    with t.open_session(timeout=15) as ch:
        ch.set_combine_stderr(True)
        ch.exec_command(cmd)
        buf=bytearray()
        total=0
        lines=[]
        marker=b'UD_SUDO_PASSWORD>'
        sudo_tries=0
        held=sudo_password
        sudo_password=None
        def note(line):
            # Show OS, update count, and cleanup as each line arrives. The rest of APT can still be running.
            if not progress_name:return
            if line.startswith('UD_OS '):detect_os(progress_name,line)
            elif line.startswith('UD_CLEANUP '):events.put(('cleanup',progress_name,cleanup_label(0,line)))
            elif cmd in ('check','upgrade') and line[:1].isdigit() and ' upgraded, ' in line:
                events.put((progress_name,status(0,line,cmd),''))
        while True:
            if ch.recv_ready():
                chunk=ch.recv(32768)
                if not chunk:
                    if not ch.exit_status_ready():
                        time.sleep(.05)
                        continue
                else:
                    total+=len(chunk)
                    if total>MAX_OUTPUT:
                        raise RuntimeError(f'Server output exceeded the {MAX_OUTPUT:,}-byte (16 MB) safety limit.')
                    buf.extend(chunk)
                    if sudo and marker in buf:
                        # One prompt at a time, three tries on this server. Two prompts in one chunk are refused.
                        if buf.count(marker)!=1 or sudo_tries>=3:raise RuntimeError('sudo password rejected.')
                        buf=bytearray(buf.replace(marker,b'',1))
                        again=sudo_tries>0
                        sudo_tries+=1
                        # Setup tries the SSH password once. A later prompt means sudo refused it.
                        if held is not None and not again:
                            secret=held
                            held=None
                        else:secret=prompt('Server sudo','sudo password for '+label+('. Wrong password, try again.' if again else ''))
                        try:ch.sendall((secret+'\n').encode())
                        finally:secret=None
                    batch=[]
                    start=0
                    while True:
                        end=buf.find(b'\n',start)
                        if end<0:break
                        line=bytes(buf[start:end]).decode(errors='replace').rstrip()
                        start=end+1
                        if cmd=='cleanup' and line=='UD_CONFIRM_CLEANUP':
                            if not any(x.startswith('Obsolete cached downloads    ') for x in lines):
                                ch.sendall(b'NO\n')
                                report(label+' | Incomplete cleanup preview. Update the server helper first.')
                                return 64,'Update helper'
                            reply=queue.Queue()
                            events.put(('review',label,'\n'.join(lines),reply))
                            if not reply.get():
                                ch.sendall(b'NO\n')
                                return 125,'Cancelled'
                            ch.sendall(b'YES\n')
                            continue
                        lines.append(line)
                        note(line)
                        if cmd!='capabilities':batch.append(label+' | '+shown(line))
                    if start:del buf[:start]
                    if batch:report('\n'.join(batch))
                    continue
            if ch.exit_status_ready():
                if buf:
                    line=bytes(buf).decode(errors='replace')
                    lines.append(line)
                    note(line)
                    if cmd!='capabilities':report(label+' | '+shown(line))
                return ch.recv_exit_status(),'\n'.join(lines)
            else:time.sleep(.05)

def ssh_hint(name,banner):
    match=re.search(r'\b(Ubuntu|Debian)(?:[-_ ]|$)',banner,re.I)
    if match:
        events.put(('hint',name,match.group(1).capitalize()+' (SSH)'))

program_cache={}

def fetch_details(t):
    with t.open_session(timeout=15) as ch:
        ch.settimeout(110)
        ch.exec_command('details')
        raw=ch.makefile('rb').read(MAX_OUTPUT)
        if len(raw)>=MAX_OUTPUT:raise RuntimeError('Inventory too large.')
        return ch.recv_exit_status(),raw

def programs_from_details(t):
    try:code,raw=fetch_details(t)
    except Exception:return 'Unverified'
    if code==64:return 'Update helper'
    if code:return 'Unverified'
    try:data=json.loads(raw.decode('utf-8','replace'))
    except json.JSONDecodeError:return 'Unverified'
    if not isinstance(data,dict):return 'Unverified'
    if 'programs' in data:
        scanned=scanned_rows(data.get('programs'))
        if scanned is not None:return format_programs(scanned)
    return program_line(data.get('packages'))

def record_programs(name,t,cap,code):
    if t is None or code!=0 or 'details-v1' not in cap:
        text='Update helper' if t is not None and code==0 else 'Unverified'
    else:text=programs_from_details(t)
    program_cache[name]=text
    events.put(('programs',name,text))
    report(name+' | Programs: '+text)

def restricted(host,port,pin,action,private):
    if action not in ('check','upgrade','cleanup') or not pin:raise ValueError('Missing host key or invalid operation.')
    with connect(host,port,pin) as (t,_):
        t.auth_publickey('aptcheck',private)
        if not t.is_authenticated():raise RuntimeError('Restricted SSH login failed.')
        name=f'{host}:{port}'
        if action=='check':
            ssh_hint(name,t.remote_version)
            if name in servers:
                try:
                    code,out=run_channel(t,'capabilities',name)
                    display_helper(name,code,out)
                    record_programs(name,t,out,code)
                except Exception as exc:
                    events.put(('helper',name,'Unverified'))
                    record_programs(name,None,'',1)
                    report(name+' | Helper inspection failed: '+str(exc))
            else:record_programs(name,t,'details-v1',0)
        return run_channel(t,action,host,progress_name=name if action in ('check','upgrade') else None)

def install_remote(t,label,sudo_password=None):
    code,out=run_channel(t,'command -v sudo && test -x /usr/bin/python3 && test -x /usr/bin/apt-get',label)
    if code:raise RuntimeError('Setup requires sudo, python3 and apt on the server. Ask the administrator to install missing tools.')
    folder='/tmp/updatedesk-'+secrets.token_hex(16)
    with t.open_sftp_client() as ftp:
        ftp.mkdir(folder,mode=0o700)
        try:
            for path in (APP_DIR/'install.py',base/'identity.pub'):
                report('Uploading '+path.name)
                ftp.put(str(path),folder+'/'+path.name)
            report('Applying verified setup files…')
            code,out=run_channel(t,f"sudo -S -p 'UD_SUDO_PASSWORD>' -- /usr/bin/python3 -I {folder}/install.py {folder}/identity.pub",label,True,sudo_password=sudo_password)
            sudo_password=None
            if code:raise RuntimeError('Installer failed. See console above.')
        finally:
            for item in ('identity.pub','install.py'):
                with contextlib.suppress(OSError):ftp.remove(folder+'/'+item)
            with contextlib.suppress(OSError):ftp.rmdir(folder)

def setup(user,host,port,alias='',private=None):
    name=f'{host}:{port}'
    try:
        report('Connecting to '+name)
        pin=servers.get(name,[None,None,''])[2]
        normal,revoked=known_host_keys(host,port)
        if pin and pin in revoked:raise RuntimeError('Saved host key is revoked in Windows known_hosts. Verify the server and update the pin using Edit.')
        if client_pin(pin):pin=''
        matches=normal-revoked
        known=matches.pop() if len(matches)==1 else ''
        if pin and known and known!=pin:raise RuntimeError('Saved key conflicts with Windows known_hosts.')
        pin,_=ensure_setup(host,port,pin or known,user,private)
        code,out=restricted(host,port,pin,'check',private)
        if code not in (0,100):raise RuntimeError(diagnose(code,out))
        is_new=name not in servers
        reply=queue.Queue()
        row=[host,port,pin,alias,user]
        if server_off(name):row.append(True)
        events.put(('save',name,row,reply))
        if not reply.get():
            events.put((name,'Save failed after SSH setup',
                        'SSH access was configured, but the server could not be saved locally. Check the error above, then add or edit the server.'))
            return
        if is_new:events.put(('helper',name,'Current'))
        events.put(('cleanup',name,cleanup_label(code,out)))
        detect_os(name,out)
        events.put((name,status(code,out),'Server saved.'))
    except Exception as e:report('Setup stopped. '+(str(e) or type(e).__name__))
    finally:
        release_master_key()
        events.put(None)

def bundled_hashes():
    return script_hashes((APP_DIR/'install.py').read_bytes())

@lru_cache(maxsize=1)
def script_hashes(source):
    tree=ast.parse(source.decode('utf-8-sig'))
    data={n.targets[0].id:ast.literal_eval(n.value) for n in tree.body
          if isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name)
          and n.targets[0].id in ('GATE','WORKER')}
    return tuple(hashlib.sha256(data[k].encode()).hexdigest() for k in ('GATE','WORKER'))

def probe_helper(t,name,private):
    try:t.auth_publickey('aptcheck',private)
    except paramiko.AuthenticationException:return 'denied'
    if not t.is_authenticated():return 'denied'
    code,out=run_channel(t,'capabilities',name)
    return display_helper(name,code,out,strict=True)

def display_helper(name,code,out,strict=False):
    try:
        state=helper_state(name,code,out)
    except Exception as exc:
        events.put(('helper',name,'Unverified'))
        if strict:raise
        report(name+' | Cannot verify helper: '+str(exc))
        return
    label={'current':'Current','legacy':'Update needed','changed':'Update needed'}[state]
    events.put(('helper',name,label))
    if state!='current':
        reason='Older helper without hash reporting' if state=='legacy' else 'SHA-256 mismatch'
        report(name+' | '+reason+'. Use Set up selected or Update setup on all.')
    return state

def helper_state(name,code,out):
    if code==64:return 'legacy'
    if code!=0:raise RuntimeError('Could not inspect restricted helper.')
    if name in servers:detect_os(name,out)
    match=re.search(r'^UD_SHA256 ([0-9a-f]{64}) ([0-9a-f]{64})$',out,re.M)
    if not match:
        if 'UD_SHA256' in out:raise RuntimeError('Malformed helper hashes.')
        if 'cleanup-v1' in out.splitlines():return 'legacy'
        raise RuntimeError('Unrecognized helper response.')
    return 'current' if match.groups()==bundled_hashes() else 'changed'

def ensure_setup(host,port,pin,user,private):
    name=f'{host}:{port}'
    with connect(host,port,pin) as (t,pin):
        state=probe_helper(t,name,private)
    if state=='current':
        report(name+' | aptcheck login verified. Both SHA-256 hashes match.')
        return pin,'Already current'
    report(name+' | '+{'legacy':'Older helper cannot report hashes.',
        'changed':'Helper SHA-256 mismatch. Updating managed files.',
        'denied':'Key login rejected. Checking account using administrator access.'}[state])
    if not valid_admin(user) or user=='aptcheck':raise RuntimeError('A separate administrator account is required.')
    with connect(host,port,pin) as (t,_):
        password=admin_auth(t,user,name)
        try:
            code,record=run_channel(t,'getent passwd aptcheck',name)
            if code==0:
                if state=='denied':
                    raise RuntimeError('aptcheck exists but rejected this key. Verify its authorized key and SSH policy. No changes made.')
                if not any(line.startswith('aptcheck:') and line.endswith(':/var/lib/aptcheck:/usr/local/sbin/aptcheck-shell') for line in record.splitlines()):
                    raise RuntimeError('Unrecognized aptcheck account. No changes made.')
            elif code!=2 or state!='denied':
                raise RuntimeError('Could not confirm account status. No changes made.')
            install_remote(t,user+'@'+name,password)
        finally:password=None
    with connect(host,port,pin) as (t,_):
        if probe_helper(t,name,private)!='current':raise RuntimeError('Helper verification failed after setup.')
    report(name+' | Restricted login and both SHA-256 hashes verified.')
    return pin,'Updated'


def batch_setup(accounts,private):
    names=tuple(accounts)
    counts={'Updated':0,'Already current':0,'Failed':0}
    try:
        for index,name in enumerate(names,1):
            user=accounts[name]
            events.put((name,f'Checking setup ({index}/{len(names)})',''))
            try:
                host,port,pin=servers[name][:3]
                normal,revoked=known_host_keys(host,port)
                if pin and pin in revoked:raise RuntimeError('Host key is revoked in known_hosts.')
                matches=normal-revoked
                known=matches.pop() if len(matches)==1 else ''
                if known and known!=pin:raise RuntimeError('Host key conflicts with known_hosts.')
                if not pin or client_pin(pin):raise RuntimeError('Verify the server key using Edit first.')
                _,result=ensure_setup(host,port,pin,user,private)
                events.put((name,'Setup: '+result,''))
            except Exception as exc:
                result='Failed'
                events.put((name,'Setup failed',str(exc) or type(exc).__name__))
            counts[result]+=1
        report('Setup complete. '+' | '.join(f'{label}: {count}' for label,count in counts.items()))
    finally:
        release_master_key()
        events.put(None)

def setup_all():
    names=available_servers()
    if not names:return msg.showinfo('Update setup','No available servers.')
    try:private=get_master_key()
    except Exception as exc:
        reason=str(exc) or type(exc).__name__
        if reason in ('Cancelled.','Update key is locked.'):return
        return msg.showerror('Check the local SSH key pair',reason)
    accounts=AdminDialog(names).result
    if not accounts:return
    previous=servers.copy()
    for name,user in accounts.items():
        off=server_off(name)
        servers[name]=servers[name][:3]+[alias_for(name),user]
        if off:servers[name].append(True)
    try:save()
    except Exception as exc:
        servers.clear();servers.update(previous)
        return msg.showerror('Could not save usernames',str(exc) or type(exc).__name__)
    if len(accounts)<len(names):write(f'Skipping {len(names)-len(accounts)} server(s) with blank usernames.')
    retain_master_key()
    set_busy(True)
    threading.Thread(target=batch_setup,args=(accounts,private)).start()


def enroll(existing=False):
    initial=''
    if existing:
        selected=table.selection()
        if len(selected)!=1:return msg.showinfo('Setup','Select one server first.')
        initial=admin_for(selected[0])+'@'+selected[0]
    result=ServerDialog('Set up Debian or Ubuntu server',initial,alias_for(initial.partition('@')[2])).result
    if not result:return
    value,alias=result
    if not value:return
    user,_,address=value.strip().partition('@')
    try:
        if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]*',user):raise ValueError()
        host,port=endpoint(address)
    except ValueError:return msg.showerror('Invalid address','Use admin@host or admin@host:port.')
    if f'{host}:{port}' in reboots:return msg.showinfo('Setup','Wait for this server to restart.')
    if not msg.askyesno('Set up server',f'Check {host}:{port} and, if needed, upload the installer and public key and use sudo to install aptcheck or replace changed managed scripts? This grants check, upgrade and cleanup access.\nThe administrator password is asked directly.'):return
    pub=base/'identity.pub'
    if not key.exists() and not pub.exists():
        try:create_master_key()
        except Exception as exc:
            reason=str(exc) or type(exc).__name__
            if reason in ('Cancelled.','Update key is locked.'):return
            return msg.showerror('Key creation failed',reason)
    if not (key.exists() and pub.exists()):
        return msg.showerror('Incomplete key','Check '+str(base))
    try:
        private=get_master_key()
        actual=private.get_base64()
        expected=public_key_base64()
        if not secrets.compare_digest(actual.encode('ascii'),expected.encode('ascii')):
            drop_unused_key()
            return msg.showerror('Key mismatch','identity.pub does not match identity.')
    except Exception as exc:
        reason=str(exc) or type(exc).__name__
        if reason in ('Cancelled.','Update key is locked.'):return
        return msg.showerror('Check the local SSH key pair',reason)
    retain_master_key()
    set_busy(True)
    threading.Thread(target=setup,args=(user,host,port,alias,private)).start()

DARK_CELLS={
    'ok':('#123528','#b6f0d0','Current'),
    'update':('#3a2c0c','#f3d48a','Update needed'),
    'reboot':('#2a1848','#dcc8ff','Reboot required'),
    'error':('#3a1418','#ffc1c4','Error'),
    'busy':('#10283f','#c5ddff','In progress'),
    'unknown':('#1c1f24','#d0d4dc','Unverified')
}
LIGHT_CELLS={
    'ok':('#DDF5E8','#095B39','Current'),
    'update':('#FFF0C7','#814400','Update needed'),
    'reboot':('#EDE4FF','#5B279B','Reboot required'),
    'error':('#FFE1E2','#99212B','Error'),
    'busy':('#DBEEFF','#124F87','In progress'),
    'unknown':('#EBEFF4','#465367','Unverified')
}
THEMES={
    'dark':{'bg':'#000000','ink':'#f3f3f3','field':'#141414','accent':'#1f6f6a','button':'#1c1c1c','edge':'#333333',
            'head':'#161616','scroll':'#2a2a2a','press':'#2c2c2c','disabled':'#111111','dim':'#8d8d8d','cells':DARK_CELLS,'caption':1},
    'light':{'bg':'#ffffff','ink':'#1b1b1b','field':'#ffffff','accent':'#1f6f6a','button':'#f2f2f2','edge':'#d0d0d0',
             'head':'#f7f7f7','scroll':'#cfcfcf','press':'#e4e4e4','disabled':'#eeeeee','dim':'#6d6d6d','cells':LIGHT_CELLS,'caption':0},
}
COLORS=dict(DARK_CELLS)
theme_name='dark'
theme_button=None
legend_chips=[]
_caption_bound=False

def cell_tone(col,value):
    if col=='os':
        if ' → ' in value:return 'update'
        if value.endswith(' · Checking'):return 'busy'
        if re.fullmatch(r'(Ubuntu|Debian) [0-9.]+(?: LTS)?',value):return 'ok'
        return 'unknown'
    if col=='cleanup':
        if value=='Clean':return 'ok'
        if value=='Review needed':return 'error'
        if value in ('Unchecked','Unverified'):return 'unknown'
        return 'update'
    if col=='helper':
        return {'Current':'ok','Update needed':'update'}.get(value,'unknown')
    if col=='programs':
        if value=='Checking':return 'busy'
        if value in ('Unchecked','Unverified','None of these programs','No program is running'):return 'unknown'
        if value=='Update helper' or ' update' in value:return 'update'
        return 'ok'
    text=value.lower()
    if any(word in text for word in ('failed','mismatch','rejected','refused','timeout','interrupted','not verified')):
        return 'error'
    if 'reboot required' in text:return 'reboot'
    if any(word in text for word in ('available','held back','enable cleanup','pending')):return 'update'
    if text.startswith(('waiting','connecting','running','checking','updating','online | checking','offline | waiting')):return 'busy'
    if text.startswith(('up to date','completed','installed','cleanup completed','setup: updated','setup: already current')):return 'ok'
    return 'unknown'

def color_cell(name,col):
    if not cell_colors or table is None or not table.exists(name):return
    table.paint_cell(name,col)

class ServerTable(ttk.Frame):
    # Teal shows around the cells. The cells keep their status colors.
    COLS=('name','ip','os','helper','cleanup','programs','status')
    TONE_COLS=('os','helper','cleanup','programs','status')
    def __init__(self,master):
        self._xcmd=None
        self._span=None
        self.canvas=None
        self.on_open=None
        self.detail_token=0
        self.panel=None
        self.panel_for=None
        self._selection=[]
        self.anchor=None
        self.order=[]
        self.rows={}
        self.headings={}
        self._grip=None
        self._opened_for=None
        self._opened_at=0
        super().__init__(master)
        self.widths={col:width for col,width,_min in (
            ('name',145,55),('ip',160,55),('os',290,265),('helper',135,125),
            ('cleanup',225,195),('programs',260,55),('status',330,55))}
        self.min_widths={col:minw for col,_width,minw in (
            ('name',145,55),('ip',160,55),('os',290,265),('helper',135,125),
            ('cleanup',225,195),('programs',260,55),('status',330,55))}
        self.font=('Segoe UI',10)
        self.font_bold=('Segoe UI',10,'bold')
        self.columnconfigure(0,weight=1)
        self.rowconfigure(1,weight=1)
        self.header_canvas=tk.Canvas(self,height=34,highlightthickness=0,bd=0,bg=BLACK)
        self.spacer=tk.Frame(self,width=18,bg=BLACK)
        self.canvas=tk.Canvas(self,height=320,highlightthickness=0,bd=0,bg=BLACK)
        self.yscroll=ttk.Scrollbar(self,command=self.canvas.yview)
        self.header_canvas.grid(row=0,column=0,sticky='ew')
        self.spacer.grid(row=0,column=1,sticky='ns')
        self.canvas.grid(row=1,column=0,sticky='nsew')
        self.yscroll.grid(row=1,column=1,sticky='ns')
        self.head=tk.Frame(self.header_canvas,bg=BLACK)
        self.body=tk.Frame(self.canvas,bg=BLACK)
        self.header_canvas.create_window((0,0),window=self.head,anchor='nw',tags='win')
        self.canvas.create_window((0,0),window=self.body,anchor='nw',tags='win')
        self.canvas.configure(yscrollcommand=self.yscroll.set,xscrollcommand=self._on_x)
        self.canvas.bind('<MouseWheel>',self._wheel)
        self.body.bind('<MouseWheel>',self._wheel)
        self.canvas.bind('<Button-1>',self._clear)
        self.body.bind('<Configure>',self._sync_scroll)
        for col in self.COLS:self._build_heading(col)
        self.restyle()
    def _build_heading(self,col):
        head=THEMES[theme_name]['head']
        cell=tk.Frame(self.head,width=self.widths[col],height=30,bg=head)
        cell.pack(side='left',padx=3,pady=2)
        cell.pack_propagate(False)
        grip=tk.Frame(cell,width=6,cursor='sb_h_double_arrow',bg=head)
        grip.pack(side='right',fill='y')
        grip.pack_propagate(False)
        label=tk.Label(cell,text=col,anchor='w',bg=head,fg=INK,font=self.font,padx=6)
        label.pack(side='left',fill='both',expand=True)
        label.bind('<Button-1>',lambda _e,c=col:self._sort(c))
        grip.bind('<Button-1>',lambda e,c=col:self._grip_down(c,e))
        self.headings[col]={'cell':cell,'grip':grip,'label':label,'text':col,'command':None}
    def _sort(self,col):
        command=self.headings[col].get('command')
        if command:command()
    def _grip_down(self,col,event):
        self._grip={'col':col,'x':event.x_root,'width':self.widths[col]}
        event.widget.bind('<B1-Motion>',self._grip_move)
        event.widget.bind('<ButtonRelease-1>',self._grip_up)
    def _grip_move(self,event):
        drag=self._grip
        if not drag:return
        width=drag['width']+(event.x_root-drag['x'])
        self.column(drag['col'],width=max(self.min_widths[drag['col']],width))
    def _grip_up(self,event):
        event.widget.unbind('<B1-Motion>')
        event.widget.unbind('<ButtonRelease-1>')
        self._grip=None
    def _build_row(self,iid,values):
        frame=tk.Frame(self.body,bg=THEMES[theme_name]['edge'])
        cells={}
        labels={}
        text=[str(part) for part in values]
        while len(text)<len(self.COLS):text.append('')
        for col,value in zip(self.COLS,text):
            cell=tk.Frame(frame,width=self.widths[col],height=28,bg=BLACK)
            cell.pack(side='left',padx=3,pady=4)
            cell.pack_propagate(False)
            label=tk.Label(cell,text=value,anchor='w',bg=BLACK,fg=INK,font=self.font,padx=6)
            label.pack(fill='both',expand=True)
            for widget in (cell,label):
                widget.bind('<Button-1>',lambda e,i=iid:self._activate(i,e))
                widget.bind('<MouseWheel>',self._wheel)
                for key in ('<Up>','<Down>','<Home>','<End>'):widget.bind(key,self._key)
            label.configure(takefocus=1)
            cells[col]=cell
            labels[col]=label
        frame.bind('<Button-1>',lambda e,i=iid:self._activate(i,e))
        frame.bind('<MouseWheel>',self._wheel)
        self.rows[iid]={'frame':frame,'cells':cells,'labels':labels,'values':text[:len(self.COLS)]}
        self.paint_row(iid)
    def content_width(self):
        return sum(self.widths[col] for col in self.COLS)+6*len(self.COLS)
    def _on_x(self,first,last):
        self.header_canvas.xview_moveto(first)
        if self._xcmd:self._xcmd(first,last)
    def _sync_scroll(self,_event=None):
        if self.canvas is None:return
        width=self.content_width()
        height=max(self.body.winfo_reqheight(),1)
        span=(width,height)
        if self._span!=span:
            self._span=span
            self.canvas.configure(scrollregion=(0,0,width,height))
            self.header_canvas.configure(scrollregion=(0,0,width,max(self.head.winfo_reqheight(),1)))
            self.canvas.itemconfigure('win',width=width)
            self.header_canvas.itemconfigure('win',width=width)
        with contextlib.suppress(Exception):
            self.spacer.configure(width=max(18,self.yscroll.winfo_reqwidth()))
        first,last=self.canvas.xview()
        self.header_canvas.xview_moveto(first)
        if self._xcmd:self._xcmd(first,last)
    def _wheel(self,event):
        self.canvas.yview_scroll(int(-event.delta/120),'units')
        return 'break'
    def _clear(self,event):
        if event.widget is not self.canvas:return
        self._selection=[]
        self.anchor=None
        self.close_panel()
        self.restyle()
        self._emit()
    def _emit(self):
        with contextlib.suppress(Exception):self.event_generate('<<TreeviewSelect>>')
    def _open(self,iid):
        now=time.monotonic()
        if self._opened_for==iid and now-self._opened_at<0.35:return
        self._opened_for=iid
        self._opened_at=now
        if self.on_open:self.on_open(iid)
    def _activate(self,iid,event):
        shift=bool(event.state&0x1)
        ctrl=bool(event.state&0x4)
        if shift and self.anchor in self.order and iid in self.order:
            start,end=sorted((self.order.index(self.anchor),self.order.index(iid)))
            self._selection=self.order[start:end+1]
            self.restyle()
            self._emit()
            self.close_panel()
            return 'break'
        if ctrl:
            if iid in self._selection:self._selection=[item for item in self._selection if item!=iid]
            elif iid not in self._selection:self._selection.append(iid)
            self.anchor=iid
            self.restyle()
            self._emit()
            if self._selection==[iid]:self._open(iid)
            else:self.close_panel()
            with contextlib.suppress(Exception):self.rows[iid]['labels']['name'].focus_set()
            return 'break'
        self._selection=[iid]
        self.anchor=iid
        self.restyle()
        self._emit()
        with contextlib.suppress(Exception):self.rows[iid]['labels']['name'].focus_set()
        self._open(iid)
        return 'break'
    def _key(self,event):
        if not self.order:return 'break'
        current=self._selection[-1] if self._selection else None
        if current in self.order:idx=self.order.index(current)
        else:idx=0
        if event.keysym=='Down':idx=min(len(self.order)-1,idx+(current in self.order))
        elif event.keysym=='Up':idx=max(0,idx-1)
        elif event.keysym=='Home':idx=0
        elif event.keysym=='End':idx=len(self.order)-1
        else:return
        iid=self.order[idx]
        self._selection=[iid]
        self.anchor=iid
        self.restyle()
        self._emit()
        self.see(iid)
        with contextlib.suppress(Exception):self.rows[iid]['labels']['name'].focus_set()
        self._open(iid)
        return 'break'
    def _colors(self,col,value):
        if cell_colors and col in self.TONE_COLS:
            bg,fg,_label=COLORS[cell_tone(col,value)]
            return bg,fg
        return BLACK,INK
    def paint_cell(self,iid,col):
        if iid not in self.rows:return
        row=self.rows[iid]
        selected=iid in self._selection
        value=row['values'][self.COLS.index(col)]
        bg,fg=self._colors(col,value)
        row['cells'][col].configure(bg=bg)
        row['labels'][col].configure(text=value,bg=bg,fg=fg,font=self.font_bold if selected else self.font)
    def paint_row(self,iid):
        if iid not in self.rows:return
        selected=iid in self._selection
        self.rows[iid]['frame'].configure(bg=ACCENT if selected else BLACK)
        for col in self.COLS:self.paint_cell(iid,col)
    def restyle(self):
        if self.canvas is None:return
        head=THEMES[theme_name]['head']
        self.canvas.configure(bg=BLACK)
        self.header_canvas.configure(bg=head)
        self.body.configure(bg=BLACK)
        self.spacer.configure(bg=BLACK)
        self.head.configure(bg=head)
        for slot in self.headings.values():
            slot['cell'].configure(bg=head)
            slot['grip'].configure(bg=head)
            slot['label'].configure(bg=head,fg=INK)
        for iid in self.order:self.paint_row(iid)
    def configure(self,cnf=None,**kw):
        if isinstance(cnf,str) and not kw:return super().configure(cnf)
        if isinstance(cnf,dict):
            kw={**cnf,**kw}
            cnf=None
        xcmd=kw.pop('xscrollcommand',None)
        if xcmd is not None:
            self._xcmd=xcmd
            self._sync_scroll()
        if cnf is not None:return super().configure(cnf,**kw)
        if kw:return super().configure(**kw)
    def xview(self,*args):
        return self.canvas.xview(*args)
    def heading(self,col,text=None,command=None,anchor=None,**_kw):
        slot=self.headings[col]
        if text is not None:
            slot['text']=text
            slot['label'].configure(text=text)
        if command is not None:slot['command']=command
        if anchor is not None:slot['label'].configure(anchor=anchor)
    def column(self,col,what=None,*,width=None,minwidth=None):
        if what=='width':return self.widths[col]
        changed=False
        if width is not None:
            self.widths[col]=int(width)
            changed=True
        if minwidth is not None:
            self.min_widths[col]=int(minwidth)
            changed=True
        if not changed:return self.widths[col]
        for slot in (self.headings[col],):
            slot['cell'].configure(width=self.widths[col])
        for row in self.rows.values():row['cells'][col].configure(width=self.widths[col])
        self._span=None
        self._sync_scroll()
        with contextlib.suppress(Exception):self.event_generate('<Configure>')
    def exists(self,iid):
        return iid in self.rows
    def get_children(self,_item=None):
        return tuple(self.order)
    def selection(self):
        return tuple(item for item in self._selection if item in self.rows)
    def selection_set(self,items):
        picked=[items] if isinstance(items,str) else list(items)
        self._selection=[item for item in picked if item in self.rows]
        self.anchor=self._selection[-1] if self._selection else None
        if self.panel_for and self._selection!=[self.panel_for]:self.close_panel()
        self.restyle()
        self._emit()
    def insert(self,_parent,index,iid=None,values=()):
        if not iid or iid in self.rows:return iid
        self._build_row(iid,values)
        if index=='end':self.order.append(iid)
        else:self.order.insert(int(index),iid)
        self._repack()
        return iid
    def item(self,iid,option=None,*,values=None):
        if values is not None:
            text=[str(part) for part in values]
            while len(text)<len(self.COLS):text.append('')
            self.rows[iid]['values']=text[:len(self.COLS)]
            self.paint_row(iid)
            return
        current=tuple(self.rows[iid]['values'])
        if option=='values':return current
        return {'values':current}
    def set(self,iid,column,value=None):
        index=self.COLS.index(column)
        if value is None:return self.rows[iid]['values'][index]
        self.rows[iid]['values'][index]=str(value)
        self.paint_cell(iid,column)
    def delete(self,*iids):
        for iid in iids:
            if iid not in self.rows:continue
            if self.panel_for==iid:self.close_panel()
            self.rows.pop(iid)['frame'].destroy()
            self.order.remove(iid)
            self._selection=[item for item in self._selection if item!=iid]
            if self.anchor==iid:self.anchor=None
        self._repack()
    def move(self,iid,_parent,index):
        self.order.remove(iid)
        self.order.insert(int(index),iid)
        self._repack()
    def see(self,iid):
        if iid not in self.rows:return
        self.update_idletasks()
        self._span=None
        self._sync_scroll()
        y=self.rows[iid]['frame'].winfo_y()
        total=max(1,self.body.winfo_reqheight())
        self.canvas.yview_moveto(min(1,y/total))
    def _repack(self):
        for child in list(self.body.winfo_children()):child.pack_forget()
        for iid in self.order:
            self.rows[iid]['frame'].pack(fill='x',pady=(0,4))
            if self.panel is not None and self.panel_for==iid:
                self.panel.pack(fill='x',pady=(0,6))
        self.update_idletasks()
        self._span=None
        self._sync_scroll()
    def begin_detail(self):
        self.detail_token+=1
        return self.detail_token
    def mount(self,iid):
        if self.panel is not None:
            self.panel.destroy()
            self.panel=None
        self.panel=ttk.Frame(self.body,padding=(10,8))
        self.panel_for=iid
        return self.panel
    def layout_panel(self):
        self.canvas.configure(height=480)
        self._repack()
        if self.panel_for:self.see(self.panel_for)
    def close_panel(self):
        self.detail_token+=1
        self.panel_for=None
        panel=self.panel
        self.panel=None
        if panel is not None:
            panel.destroy()
            self.canvas.configure(height=320)
            self._repack()
    def bind_wheel(self,widget,skip):
        if widget in skip:return
        widget.bind('<MouseWheel>',self._wheel,add='+')
        for child in widget.winfo_children():self.bind_wheel(child,skip)

def mark_selection(*_):
    if table is None:return
    table.restyle()

def configure_colors():
    global cell_colors
    cell_colors=int(root.tk.call('info','patchlevel').split('.')[0])>=9
    if not cell_colors:return
    legend=ttk.Frame(root)
    legend.pack(fill='x',padx=18,pady=(0,8))
    legend_chips.clear()
    for tone,(bg,fg,label) in COLORS.items():
        chip=tk.Label(legend,text=label,bg=bg,fg=fg,padx=8,pady=2)
        chip.pack(side='left',padx=(0,5))
        legend_chips.append((tone,chip))
    if table is not None:table.restyle()

def recolor_status():
    if not cell_colors:return
    for tone,chip in legend_chips:
        bg,fg,_label=COLORS[tone]
        chip.configure(bg=bg,fg=fg)
    if table is not None:table.restyle()

# Named programs, matched to the package a server actually installs. The first installed package wins.
PROGRAMS=(
    ('Docker',('docker-ce','docker.io')),
    ('UniFi Network',('unifi',)),
    ('UniFi OS',('unifi-core',)),
    ('Proxmox',('pve-manager',)),
    ('Jellyfin',('jellyfin',)),
    ('Plex',('plexmediaserver',)),
    ('Sonarr',('sonarr',)),
    ('Radarr',('radarr',)),
)

def changed_packages(out):
    names=set()
    for name in re.findall(r'^Inst (\S+)',out,re.M):
        names.add(name.split(':',1)[0])
    block=re.search(r'(?m)^The following packages have been kept back:\n((?:^[ \t]+\S.*\n)*)',out)
    if block:
        for name in block.group(1).split():
            names.add(name.split(':',1)[0])
    return names

def program_flags(out):
    names=changed_packages(out)
    return [label for label,pkgs in PROGRAMS if any(pkg in names for pkg in pkgs)]

def program_line(packages):
    if not isinstance(packages,list):return 'Unverified'
    rows=program_rows(packages)
    if not rows:return 'None of these programs'
    return format_programs(rows)

def format_programs(rows):
    updates=[label+' update' for label,_pkg,_installed,state,_candidate in rows if state=='Update']
    if not updates:return 'Up to date'
    if len(updates)<=8:return ', '.join(updates)
    return ', '.join(updates[:8])+' +'+str(len(updates)-8)

def ordinary_service(label):
    low=label.casefold()
    if 'getty' in low or 'fpm' in low or low.startswith('uos') or low.startswith('networkmanager') or low.startswith('chrony'):return True
    return low in {'postfix','dns','dnsmasq','named','bind9','unbound','resolvconf','modemmanager','snapd'}

def scanned_rows(programs):
    if not isinstance(programs,list):return None
    rows=[]
    seen=set()
    for item in programs:
        if not isinstance(item,(list,tuple)) or len(item)<4:continue
        label,pkg,installed,candidate=(str(part)[:80] for part in item[:4])
        if not label or label in seen or ordinary_service(label) or not (installed or candidate):continue
        seen.add(label)
        state='Update' if candidate else 'Current'
        rows.append((label,pkg,installed,state,candidate))
        if len(rows)>=40:break
    return rows

def program_rows(packages):
    by={}
    for item in packages or ():
        if item and item[0] not in by:by[item[0]]=item
    rows=[]
    for label,pkgs in PROGRAMS:
        chosen=next((by[pkg] for pkg in pkgs if pkg in by),None)
        if not chosen:continue
        candidate=chosen[3] if len(chosen)>3 else ''
        rows.append((label,chosen[0],chosen[2],'Update' if candidate else 'Current',candidate))
    return rows

def status(code,out,action='check'):
    if code:return diagnose(code,out)
    summaries=re.findall(r'^(\d+) upgraded, (\d+) newly installed, \d+ to remove and (\d+) not upgraded',out,re.M)
    pieces=[]
    if 'Reboot required.' in out:pieces.append('Reboot required')
    if summaries:
        upgraded,new,held=map(int,summaries[-1])
        count=upgraded+new
        if action=='upgrade':
            pieces.append(f'Installed {count} update'+('' if count==1 else 's'))
        elif count:
            pieces.append(f'{count} update'+('' if count==1 else 's')+' available')
        elif not held and not pieces:pieces.append('Up to date')
        if held:pieces.append(f'{held} held back')
    elif not pieces:pieces.append('Check completed' if action=='check' else 'Completed')
    if action=='check':
        for label in program_flags(out):pieces.append(label+' update')
    return ' | '.join(pieces)


def cleanup_label(code,out):
    if code==64:return 'Update helper'
    if code:return 'Unverified'
    if 'UD_CLEANUP review' in out:return 'Review needed'
    if 'UD_CLEANUP unknown' in out:return 'Unverified'
    match=re.search(r'^UD_CLEANUP (\d+) (\d+) (-?\d+)$',out,re.M)
    if not match:return 'Update helper'
    packages,files,size=map(int,match.groups())
    parts=[]
    if packages:parts.append(f'{packages} pkg' if packages==1 else f'{packages} pkgs')
    if files:parts.append(f'{files} file' if files==1 else f'{files} files')
    if not parts:return 'Clean'
    amount='size unknown'
    if size>=0:
        for unit in ('B','kB','MB','GB','TB'):
            if size<1000 or unit=='TB':
                amount='≈ '+(f'{size:.3g}' if size<100 else f'{size:.0f}')+' '+unit
                break
            size/=1000
    return amount+' · '+' + '.join(parts)

def is_lts(version,description):
    if 'LTS' in description:return True
    # Older helpers only returned VERSION_ID. Recognize Ubuntu's even-year April LTS series.
    series=version.split('.')
    return len(series)>=2 and series[1]=='04' and int(series[0])>=8 and int(series[0])%2==0


def detect_os(name,out):
    match=re.search(r'^UD_OS ([a-z0-9._-]+) *([0-9.]*(?: LTS)?)$',out,re.M)
    if match:
        distro,version=match.groups()
        events.put(('distro',name,(distro.capitalize()+' '+version).strip()))

def worker(names,action,private):
    def run_one(name):
        if action=='check':
            program_cache.pop(name,None)
            events.put(('helper',name,'Unverified'))
            events.put(('programs',name,'Checking'))
        if action!='cleanup':events.put(('cleanup',name,'Unverified'))
        events.put((name,'Running',''))
        try:
            code,out=restricted(*servers[name][:3],action,private)
            if action=='check':
                detect_os(name,out)
                if 'UD_OS ' not in out:report(name+' | No OS version reported. Use Update setup on all for exact versions.')
            if code!=125:events.put(('cleanup',name,cleanup_label(code,out)))
            result=status(code,out,action)
            if action=='cleanup':
                result={0:'Cleanup completed',64:'Use Set up selected to enable cleanup',125:'Cleanup cancelled'}.get(code,result)
            if action=='cleanup' and 'Nothing to clean.' in out:result='Nothing to clean'
            events.put((name,result,''))
        except paramiko.AuthenticationException:
            events.put((name,'Login rejected. Use Set up selected.',''))
            if action=='check' and program_cache.get(name) in (None,'Checking'):events.put(('programs',name,'Unverified'))
        except Exception as e:
            events.put((name,'Failed',str(e) or type(e).__name__))
            if action=='check' and program_cache.get(name) in (None,'Checking'):events.put(('programs',name,'Unverified'))
    try:
        if action=='check' and len(names)>1:
            with ThreadPoolExecutor(max_workers=min(10,len(names))) as pool:
                list(pool.map(run_one,names))
        else:
            for name in names:run_one(name)
    finally:
        release_master_key()
        events.put(None)

class CleanupReview(simpledialog.Dialog):
    def __init__(self,label,preview):
        self.preview=preview
        super().__init__(root,'Review cleanup on '+label)
    def body(self,parent):
        from tkinter.scrolledtext import ScrolledText
        ttk.Label(parent,text='Review the items APT would remove. Cached downloads are not installed packages.').pack(anchor='w')
        view=ScrolledText(parent,width=82,height=18,wrap='word',bg=BLACK,fg=INK,insertbackground=INK)
        view.pack(pady=8)
        view.insert('end',self.preview)
        view.configure(state='disabled')
        ttk.Label(parent,text='Actual space freed may vary. This preview expires after five minutes.').pack(anchor='w')
        self.after(300000,self.cancel)
    def buttonbox(self):
        bar=ttk.Frame(self)
        bar.pack(pady=10)
        cancel=ttk.Button(bar,text='Cancel',command=self.cancel)
        cancel.pack(side='left',padx=6)
        ttk.Button(bar,text='Confirm cleanup',command=self.ok).pack(side='left')
        self.bind('<Escape>',self.cancel)
    def apply(self):self.result=True

reboots={}
waiting=set()
foreground=False

def selected_reboot():
    for name in table.selection():
        if name in reboots:return name
    return None

def refresh_controls(*args):
    name=selected_reboot()
    for b in buttons:
        blocked=foreground or (name and b['text'] not in ('Add server','Check all','Update setup on all'))
        b.configure(state='disabled' if blocked else 'normal')
    if name in waiting and not reboots[name].is_set():
        stop_button.grid()
    else:stop_button.grid_remove()
    refresh_off_button()
    mark_selection()

def refresh_off_button():
    if off_button is None or table is None:return
    selected=table.selection()
    label='Enable' if selected and all(server_off(name) for name in selected) else 'Disable'
    if str(off_button.cget('text'))!=label:off_button.configure(text=label)

def toggle_servers():
    names=list(table.selection())
    if not names:return msg.showinfo('Servers','Select one or more servers first. Ctrl+A selects every server.')
    enable=all(server_off(name) for name in names)
    previous=servers.copy()
    for name in names:
        host,port,pin=servers[name][:3]
        row=[host,port,pin,alias_for(name),admin_for(name)]
        if not enable:row.append(True)
        servers[name]=row
    try:save()
    except Exception as exc:
        servers.clear();servers.update(previous)
        return msg.showerror('Could not save server',str(exc) or type(exc).__name__)
    for name in names:
        state=table.set(name,'status') if table.exists(name) else 'Unchecked'
        if enable and state=='Off':state='Unchecked'
        if not enable and state=='Unchecked':state='Off'
        show_server(name,state)
    refresh_controls()

def select_all_servers(event=None):
    current=None
    with contextlib.suppress(Exception):current=root.focus_get()
    if current is not None and current.winfo_class() in ('Entry','TEntry','Text'):return
    if table is None:return
    rows=table.get_children()
    if not rows:return 'break'
    table.selection_set(rows)
    return 'break'

def stop_selected():
    name=selected_reboot()
    if name in waiting:
        reboots[name].set()
        write(name+' | Stopping monitoring…')
        refresh_controls()

def set_busy(value):
    global foreground
    foreground=value
    refresh_controls()

def available_servers():
    names=table.get_children()
    skipped=[name for name in names if name in reboots]
    if skipped:write('Skipping reboot in progress: '+', '.join(skipped))
    ready=tuple(name for name in names if name not in reboots and not server_off(name))
    off=[name for name in names if server_off(name) and name not in reboots]
    if off and ready:write('Leaving turned-off servers: '+', '.join(off))
    return ready

def close_window():
    if foreground or reboots:
        msg.showinfo('Busy','Wait for active operations to finish. To stop monitoring, select a restarting server and click Stop waiting.')
    else:root.destroy()


def poll():
    try:
        for _ in range(100):
            try:entry=events.get_nowait()
            except queue.Empty:break
            if entry is None:
                set_busy(False)
                continue
            if entry[0]=='monitor':
                _,name,active=entry
                if active:waiting.add(name)
                else:waiting.discard(name)
                refresh_controls()
                continue
            if entry[0]=='reboot_done':
                waiting.discard(entry[1])
                reboots.pop(entry[1],None)
                refresh_controls()
                continue
            if entry[0] in ('helper','cleanup','programs'):
                if entry[0]=='programs' and entry[2]!='Checking':program_cache[entry[1]]=entry[2]
                if table.exists(entry[1]):
                    table.set(entry[1],entry[0],entry[2])
                    color_cell(entry[1],entry[0])
                continue
            if entry[0]=='hint':
                _,name,hint=entry
                if table.exists(name) and table.set(name,'os') in ('Unknown','Ubuntu (SSH)','Debian (SSH)'):
                    table.set(name,'os',hint)
                continue
            if entry[0]=='feed':
                finish_feed(entry[1],entry[2])
                continue
            if entry[0]=='distro':
                display_os(entry[1],entry[2])
                continue
            if entry[0]=='review':
                _,label,preview,reply=entry
                decision=False
                try:decision=bool(CleanupReview(label,preview).result)
                except Exception as exc:
                    with contextlib.suppress(Exception):
                        write('Cleanup review failed: '+(str(exc) or type(exc).__name__))
                finally:reply.put(decision)
                continue
            if entry[0]=='log':
                write(entry[1])
                continue
            if entry[0]=='app-update-auth':
                ask_update_token()
                continue
            if entry[0]=='app-update-error':
                hide_update_progress()
                write('Update check: '+entry[1])
                if entry[1].startswith('GitHub rejected'):
                    msg.showerror('UpdateDesk update',entry[1]+'\nThe next start asks for a token again.')
                continue
            if entry[0]=='app-update-progress':
                show_update_progress(entry[1],entry[2])
                continue
            if entry[0]=='app-update':
                _,found,notice=entry
                try:
                    if found:present_app_update(*found,notice)
                    elif notice:
                        _update_auth.clear()
                        present_urgent(notice)
                except Exception as exc:
                    write('Update check: '+(str(exc) or type(exc).__name__))
                continue
            if entry[0]=='uninstall-local':
                set_busy(False)
                begin_local_uninstall(entry[1])
                continue
            if entry[0]=='uninstall-stop':
                set_busy(False)
                write('UpdateDesk was left on this PC. Helper changes that already finished stay as they are.')
                continue
            if entry[0]=='app-update-ready':
                try:
                    show_update_progress(len(entry[1]),len(entry[1]))
                    update_label.configure(text='Download finished. UpdateDesk will close and open again.')
                    root.update_idletasks()
                    stage_update(entry[1])
                except Exception as exc:
                    hide_update_progress()
                    msg.showerror('UpdateDesk update',str(exc) or type(exc).__name__)
                    continue
                root.after(100,finish_app_update)
                continue
            if entry[0]=='prompt':
                _,title,label,confirm,masked,reply=entry
                value=None
                try:value=_ask_dialog(title,label,confirm,masked)
                except Exception as exc:
                    with contextlib.suppress(Exception):
                        write('Dialog failed: '+(str(exc) or type(exc).__name__))
                finally:reply.put(value)
                continue
            if entry[0]=='save':
                _,name,row,*extra=entry
                reply=extra[0] if extra else None
                success=False
                existed=name in servers
                previous=servers.get(name)
                servers[name]=row
                try:
                    save()
                    success=True
                except Exception as exc:
                    if existed:servers[name]=previous
                    else:servers.pop(name,None)
                    if table.exists(name):
                        table.set(name,'status','Failed')
                        color_cell(name,'status')
                    write(name+' | Could not save server: '+(str(exc) or type(exc).__name__))
                finally:
                    if reply is not None:reply.put(success)
                if success:
                    show_server(name,'Checking')
                    sort_table()
                    table.see(name)
                    table.selection_set(name)
                continue
            name,state,out=entry
            if table.exists(name):
                table.set(name,'status',state)
                color_cell(name,'status')
            write(name+'  '+state+'\n'+out)
    except Exception as exc:
        with contextlib.suppress(Exception):
            write('UpdateDesk error: '+(str(exc) or type(exc).__name__))
    finally:
        with contextlib.suppress(Exception):root.after(100 if events.empty() else 1,poll)

def reboot_selected():
    selected=table.selection()
    if len(selected)!=1:return msg.showinfo('Reboot','Select one server first.')
    name=selected[0]
    if server_off(name):return msg.showinfo('Reboot','This server is turned off. Click Enable to include it.')
    if name in reboots:return
    host,port,pin=servers[name][:3]
    if not pin or client_pin(pin):
        return msg.showerror('Reboot','Verify the server host key in Edit first.')
    user=admin_for(name)
    if not user:
        user=simpledialog.askstring('Reboot','Administrator username for '+name+' (use Edit to save it)')
        if not user:return
        user=user.strip()
    if not valid_admin(user) or user=='aptcheck':
        return msg.showerror('Reboot','Choose a separate administrator username in Edit.')
    target=f'{user}@{host}:{port}'
    if not msg.askyesno('Confirm server reboot',f"Reboot {alias_for(name) or host} now?\n\n{target}\n\nThis interrupts services and active sessions. Check that no updates are running.",icon='warning',default='no'):return
    try:private=get_master_key()
    except Exception as exc:
        reason=str(exc) or type(exc).__name__
        if reason in ('Cancelled.','Update key is locked.'):return
        return msg.showerror('Unlock SSH key',reason)
    reboots[name]=threading.Event()
    refresh_controls()
    threading.Thread(target=reboot_worker,args=(name,host,port,pin,user,reboots[name],private)).start()


def wait_for_restart(name,host,port,pin,previous,stop_monitor,private):
    deadline=time.monotonic()+600
    offline=False
    events.put(('monitor',name,True))
    events.put((name,'Waiting for restart','Monitoring SSH for up to 10 minutes.'))
    while time.monotonic()<deadline:
        if stop_monitor.is_set():break
        try:
            with socket.create_connection((host,port),timeout=2):
                pass
        except OSError:
            if not offline:events.put((name,'Offline | waiting for SSH',''))
            offline=True
            if stop_monitor.wait(3):break
            continue
        try:
            with connect(host,port,pin) as (t,_):
                t.auth_publickey('aptcheck',private)
                if not t.is_authenticated():raise RuntimeError('Restricted login failed.')
                with t.open_session(timeout=10) as ch:
                    ch.settimeout(10)
                    ch.exec_command('capabilities')
                    output=ch.makefile('rb').read(4096).decode(errors='replace')
                    code=ch.recv_exit_status()
                match=re.search(r'^UD_BOOT ([0-9a-f-]{36})$',output,re.M)
                if previous and match:
                    ready=match[1]!=previous
                    note='New boot ID verified.'
                elif code in (0,64):
                    ready=offline
                    note='SSH returned after downtime. Boot ID unavailable.'
                else:
                    ready=False
                if ready and not stop_monitor.is_set():
                    events.put(('monitor',name,False))
                    events.put((name,'Online | checking updates',note))
                    display_helper(name,code,output)
                    try:code,out=run_channel(t,'check',host)
                    except (OSError,EOFError,paramiko.SSHException) as exc:
                        events.put((name,'Online | check interrupted',str(exc)))
                        return
                    detect_os(name,out)
                    events.put(('cleanup',name,cleanup_label(code,out)))
                    events.put((name,status(code,out),'Post-reboot check finished.'))
                    return
        except paramiko.AuthenticationException:
            events.put((name,'Online | aptcheck login rejected','Verify the restricted account.'))
            return
        except (OSError,EOFError,paramiko.SSHException):
            if offline:report(name+' | SSH is starting. Retrying…')
        if stop_monitor.wait(5):break
    if stop_monitor.is_set():
        events.put((name,'Monitoring stopped','Stopping monitoring does not cancel the reboot.'))
    else:
        events.put((name,'Restart not verified','Timed out. Check the server manually. The reboot was not repeated.'))

def reboot_worker(name,host,port,pin,user,stop_monitor,private):
    requested=False
    previous=''
    try:
        events.put((name,'Connecting as '+user,''))
        try:
            with connect(host,port,pin) as (t,_):
                admin_auth(t,user,name)
                if not t.is_authenticated():raise RuntimeError('Administrator login failed.')
                with t.open_session(timeout=10) as ch:
                    ch.settimeout(10)
                    ch.exec_command('/usr/bin/cat /proc/sys/kernel/random/boot_id')
                    value=ch.makefile('rb').read(128).decode(errors='replace').strip()
                    if re.fullmatch('[0-9a-f-]{36}',value):previous=value
                requested=True
                code,out=run_channel(t,"sudo -S -p 'UD_SUDO_PASSWORD>' -- /usr/bin/systemctl reboot",user+'@'+name,True)
                if code>0:
                    events.put((name,'Reboot failed',out or f'Command exited with status {code}.'))
                    return
        except (OSError,EOFError,paramiko.SSHException):
            if not requested:raise
            report(name+' | SSH disconnected during reboot request.')
        wait_for_restart(name,host,port,pin,previous,stop_monitor,private)
    except Exception as exc:
        reason=str(exc) or type(exc).__name__
        state='Reboot monitoring failed' if requested else 'Reboot failed'
        if reason=='Cancelled.':state='Reboot cancelled'
        events.put((name,state,reason))
    finally:
        events.put(('reboot_done',name))


def startup_unlock_failed(reason):
    # Cancel on the passphrase that opens the program closes the window.
    if _update_closing:
        write('Passphrase window closed so the update can continue.')
        return
    if reason=='Update key is locked.':
        root.destroy()
        return
    write('Startup check skipped. '+reason)

def start(action,all_hosts=False,startup=False):
    # A hidden list has no rows yet. Ask for the passphrase before Check all can see the saved servers.
    if not list_revealed and servers and table is not None and not table.get_children():
        if not key.is_file():
            write('Startup check skipped. SSH key missing at '+str(key))
            return
        try:get_master_key()
        except Exception as exc:
            reason=str(exc) or type(exc).__name__
            if startup or _update_closing:
                startup_unlock_failed(reason)
            elif reason in ('Cancelled.','Update key is locked.'):return
            else:msg.showerror('Unlock SSH key',reason)
            return
    names=available_servers() if all_hosts else tuple(table.selection())
    if not all_hosts:
        off=[name for name in names if server_off(name)]
        names=tuple(name for name in names if name not in off)
        if off and names:write('Leaving turned-off servers: '+', '.join(off))
        elif off:return msg.showinfo('Servers','Those servers are turned off. Click Enable to include them.')
    if any(n in reboots for n in names):return
    if not names:
        if startup:
            write('Startup check skipped. Turned-off servers stay in the list.')
            return
        if all_hosts and any(server_off(name) for name in table.get_children()):
            return msg.showinfo('Servers','Every server is turned off. Click Enable to include one.')
        return msg.showinfo('Servers','Add or select an available server first.')
    if not key.exists():return msg.showinfo('SSH','Create the SSH key first.')
    if action=='upgrade':
        target=names[0] if len(names)==1 else str(len(names))+' selected servers'
        if not msg.askyesno('Install updates','Install current upgrades on '+target+'? Services may restart. Keep this window open.'):return
    try:
        private=get_master_key()
    except Exception as exc:
        reason=str(exc) or type(exc).__name__
        if startup:
            startup_unlock_failed(reason)
            return
        if reason in ('Cancelled.','Update key is locked.'):return
        return msg.showerror('Unlock SSH key',reason)
    if startup:write('Checking all saved servers…')
    retain_master_key()
    set_busy(True)
    threading.Thread(target=worker,args=(names,action,private)).start()
import urllib.error
import urllib.parse
import urllib.request
release_cache={}
pending_feeds=set()

def nums(version):
    return tuple(map(int,version.split('.')))+(0,)*(3-version.count('.')-1)

def fetch_versions(distro):
    url={'ubuntu':'https://changelogs.ubuntu.com/meta-release',
         'debian':'https://deb.debian.org/debian/dists/stable/Release'}[distro]
    with urllib.request.urlopen(url,timeout=10) as response:
        feed=response.read(4000000).decode('utf-8')
    if distro=='debian':
        return re.search(r'^Version: ([0-9]+(?:\.[0-9]+)?)\s*$',feed,re.M)[1],None
    versions=re.findall(r'^Version: ([0-9]+\.[0-9]+(?:\.[0-9]+)?)( LTS)?\s*$',feed,re.M)
    return max((v for v,l in versions),key=nums),max((v for v,l in versions if l),key=nums)

def fetch_for_list(distro):
    try:versions=fetch_versions(distro)
    except Exception:versions=None
    events.put(('feed',distro,versions))

def release_label(label,versions):
    if not versions:return label+' · Unverified'
    distro,installed,*suffix=label.split()
    latest,lts=versions
    if distro=='Debian':
        if '.' not in installed and installed==latest.split('.')[0]:return label+' · Point unknown'
        if nums(installed)>nums(latest):return label+' · Above stable'
        return label+' → '+latest if nums(installed)<nums(latest) else label
    if nums(installed)>nums(latest):return label+' · Above latest'
    if is_lts(installed,suffix):
        if nums(installed)>nums(lts):return label+' · Above latest LTS'
        return label+' → '+lts+' LTS' if nums(installed)<nums(lts) else label
    if nums(installed)<nums(latest):
        return label+' → '+latest+(' LTS' if latest==lts else ' interim')
    return label

def display_os(name,label):
    if not table.exists(name):return
    match=re.fullmatch(r'(Ubuntu|Debian) [0-9]+(?:\.[0-9]+){0,2}(?: LTS)?',label)
    if match:
        distro=match[1].lower()
        at,versions=release_cache.get(distro,(-1,None))
        if at<0 or time.monotonic()-at>(3600 if versions else 60):
            if distro not in pending_feeds:
                pending_feeds.add(distro)
                threading.Thread(target=fetch_for_list,args=(distro,),daemon=True).start()
            label+=' · Checking'
        else:label=release_label(label,versions)
    table.set(name,'os',label)
    color_cell(name,'os')

def finish_feed(distro,versions):
    pending_feeds.discard(distro)
    release_cache[distro]=(time.monotonic(),versions)
    if not versions:write(distro.capitalize()+' release feed unavailable. OS comparison unverified.')
    for name in table.get_children():
        label=re.split(' → | · ',table.set(name,'os'))[0]
        if label.startswith(distro.capitalize()+' '):display_os(name,label)

def release_text(data):
    distro=data['distro']
    version=data['version']
    if distro not in ('ubuntu','debian') or not re.fullmatch(r'\d+(?:\.\d+)*',version):
        return 'No stable release comparison for this system.'
    versions=release_cache.get(distro,(0,None))[1]
    if not versions:return 'Release feed unavailable. Latest release could not be verified.'
    latest,lts=versions
    def compare(label,latest,installed):
        left,right=nums(installed),nums(latest)
        result='Current' if left==right else 'Newer release published' if left<right else 'Installed version is newer'
        return f'{label} {latest}   |   {result}'
    if distro=='debian':
        if '.' not in version and version==latest.split('.')[0]:return 'Debian stable '+latest+'   |   Same series, point version unknown'
        return compare('Debian stable',latest,version)

    match=re.search(r'\b(\d+\.\d+(?:\.\d+)?)\b',data['pretty'])
    installed=match[1] if match else version
    if is_lts(installed,data['pretty']):return compare('Latest LTS',lts,installed)
    return compare('Ubuntu latest',latest,installed)+'\n'+compare('Latest LTS',lts,installed)

def detail_query(name,row,results,private):
    try:
        host,port,pin=row[:3]
        if not pin or client_pin(pin):raise RuntimeError('Check the host key using Edit.')
        with connect(host,port,pin) as (t,_):
            t.auth_publickey('aptcheck',private)
            with t.open_session(timeout=15) as ch:
                ch.settimeout(110)
                ch.exec_command('details')
                raw=ch.makefile('rb').read(16000000)
                if len(raw)>=16000000:raise RuntimeError('Inventory too large.')
                code=ch.recv_exit_status()
                if code==64:raise RuntimeError('Older server helper. Run Update setup on all once.')
                if code:raise RuntimeError('Inventory failed. Check dpkg-query and the server helper.')
                data=json.loads(raw)
        results.put(('inventory',data))
    except Exception as exc:
        results.put(('error',str(exc) or type(exc).__name__))
        return
    finally:release_master_key()


def kernel_named(name):
    return name.startswith(('linux-image-','proxmox-kernel-','pve-kernel-'))

def kernel_place(data):
    # A Proxmox LXC reports the host kernel and does not install that package.
    running=data.get('running') or ''
    if not running.endswith('-pve'):return ''
    for package,*_ in data.get('packages') or ():
        if running in package and kernel_named(package):return 'host'
    return 'lxc'

def kernel_info(data):
    running=data['running']
    if kernel_place(data)=='lxc':
        return 'Running kernel   '+running+'\nProxmox LXC. This container uses the host kernel and has no kernel package of its own.'
    backup=data.get('backup','')
    images=set()
    for package,*_ in data['packages']:
        match=re.fullmatch(r'linux-image-(?:unsigned-)?([0-9][0-9]*\..+)',package)
        if match:images.add(match[1])
    alternatives=sorted(images-{running,backup},key=lambda x:tuple(int(n) for n in re.findall(r'\d+',x)),reverse=True)
    if backup==running:note='vmlinuz.old points to the running kernel'
    elif backup:note=backup+' (vmlinuz.old)'
    else:note='No verified backup link' if 'backup' in data else 'Update helper to verify vmlinuz.old'
    text='Running kernel   '+running+'\nBackup image   '+note
    if kernel_place(data)=='host':text+='\nProxmox host. Its kernel packages are named proxmox-kernel.'
    if alternatives:text+='\nOther installed images   '+', '.join(alternatives[:3])+('  …' if len(alternatives)>3 else '')
    return text


def details(name):
    if table is None or not name:return
    table.close_panel()
    if name not in servers:return
    if name in reboots:return msg.showinfo('Server details','Wait for this server to restart.')
    row=servers[name][:]
    if not row[2] or client_pin(row[2]):return msg.showerror('Server details','Verify the server host key using Edit first.')
    try:private=get_master_key()
    except Exception as exc:
        reason=str(exc) or type(exc).__name__
        if reason in ('Cancelled.','Update key is locked.'):return
        return msg.showerror('Unlock SSH key',reason)
    server=name
    token=table.begin_detail()
    panel=table.mount(server)
    head=ttk.Frame(panel)
    head.pack(fill='x')
    ttk.Button(head,text='Close',command=table.close_panel).pack(side='left',padx=(0,10))
    ttk.Label(head,text=(alias_for(server) or row[0])+'   ·   '+server,font=('Segoe UI',13,'bold')).pack(side='left',anchor='w')
    info=ttk.Label(panel,text='Reading server inventory…',wraplength=980,justify='left')
    info.pack(anchor='w',pady=(6,2))
    release=ttk.Label(panel,text='',font=('Segoe UI',10,'bold'),wraplength=980,justify='left')
    release.pack(anchor='w')
    ttk.Label(panel,text='Release comparison uses public feeds. Upgrade eligibility may differ.').pack(anchor='w',pady=(2,6))
    bar=ttk.Frame(panel)
    bar.pack(fill='x',pady=(0,6))
    search=tk.StringVar(master=panel)
    ttk.Label(bar,text='Search').pack(side='left')
    ttk.Entry(bar,textvariable=search,width=24).pack(side='left',padx=(6,0))
    book=ttk.Notebook(panel)
    book.pack(fill='both',expand=True)
    grids={}
    for tab_title in ('Programs','Updates','All installed','Kernels'):
        page=ttk.Frame(book,padding=4)
        book.add(page,text=tab_title)
        grid=ttk.Treeview(page,columns=('Package','Arch','Installed','Candidate'),show='headings',height=8)
        scroll=ttk.Scrollbar(page,command=grid.yview)
        scroll.pack(side='right',fill='y')
        grid.configure(yscrollcommand=scroll.set)
        grid.pack(fill='both',expand=True)
        for col,width in zip(grid['columns'],(300,65,240,240)):
            grid.heading(col,text=col,anchor='w')
            grid.column(col,width=width)
        grid.bind('<MouseWheel>',lambda e,g=grid:(g.yview_scroll(int(-e.delta/120),'units'),'break')[1])
        grids[tab_title]=grid
    footer=ttk.Label(panel,text='Candidates use the last refreshed APT lists and can include held packages.',wraplength=980,justify='left')
    footer.pack(anchor='w',pady=(6,0))
    packages=[]
    found=[]
    scanned={'on':False}
    kernel_roles={}
    kernel_view={'place':'','running':''}
    seen={'ok':False}
    def current_tab():
        try:
            selected=book.select()
            if selected:return book.tab(selected,'text')
        except Exception:pass
        return 'Programs'
    def render(*_):
        if token!=table.detail_token or not panel.winfo_exists():return
        tab=current_tab()
        grid=grids[tab]
        grid.delete(*grid.get_children())
        term=search.get().casefold()
        titles=('Program','Package','Installed','Status') if tab=='Programs' else ('Package','Arch','Installed','Candidate')
        for col,title in zip(grid['columns'],titles):
            grid.heading(col,text=title,anchor='w')
        if tab=='Programs':
            if not seen['ok']:
                footer.configure(text='Reading server inventory…')
                return
            rows=found if scanned['on'] else program_rows(packages)
            for label,pkg,installed,state,candidate in rows:
                text='Up to date' if state=='Current' else state+' · '+candidate
                if term and term not in ' '.join((label,pkg,installed,text)).casefold():continue
                grid.insert('','end',values=(label,pkg,installed,text))
            shown=len(grid.get_children())
            updates=sum(state=='Update' for _,_,_,state,_ in rows)
            if shown:footer.configure(text=f'{shown} programs   |   {updates} with an update')
            elif term:footer.configure(text='No matching program.')
            else:footer.configure(text='Up to date.' if scanned['on'] else 'No Docker, UniFi, Proxmox, or media program is installed from a package.')
            return
        for item in packages:
            if tab=='Updates' and not item[3]:continue
            if tab=='Kernels' and not kernel_named(item[0]):continue
            if term and term not in ' '.join(map(str,item)).casefold():continue
            display=item
            if tab=='Kernels':
                role=kernel_roles.get(item[0],'')
                if role:display=[role+' | '+item[0],*item[1:]]
            grid.insert('','end',values=display)
        shown=len(grid.get_children())
        if tab=='Kernels' and kernel_view['place']=='lxc' and not shown:
            footer.configure(text='Proxmox LXC. No kernel package is installed here. The host kernel is '+kernel_view['running']+'.')
        else:
            footer.configure(text=f'{shown} shown   |   {len(packages)} installed   |   Candidates use cached APT lists and can include held packages.')
    pending=None
    def search_changed(*_):
        nonlocal pending
        if not panel.winfo_exists():return
        if pending:panel.after_cancel(pending)
        pending=panel.after(150,render)
    search.trace_add('write',search_changed)
    book.bind('<<NotebookTabChanged>>',render)
    results=queue.Queue()
    def receive():
        if token!=table.detail_token or not panel.winfo_exists():return
        if results.empty():
            panel.after(120,receive)
            return
        kind,value=results.get()
        if kind=='error':
            info.configure(text=value)
            return
        packages.extend(value['packages'])
        seen['ok']=True
        if 'programs' in value:
            scanned['on']=True
            found.extend(scanned_rows(value.get('programs')) or [])
        kernel_view['place']=kernel_place(value)
        kernel_view['running']=value['running']
        backup=value.get('backup') or ''
        for item in packages:
            pkg=item[0]
            if not kernel_named(pkg):continue
            if value['running'] and value['running'] in pkg:kernel_roles[pkg]='Running'
            elif backup and backup in pkg:kernel_roles[pkg]='Backup link'
        label=value['distro'].capitalize()+' '+value['version']
        if value['distro']=='ubuntu' and ' LTS' in value['pretty']:
            label=re.sub(r'^Ubuntu [0-9.]+ LTS.*',lambda m:m[0].split(' LTS')[0]+' LTS',value['pretty'])
        if servers.get(server)==row:display_os(server,label)
        summary=label+'   ·   '+value['pretty']+'\n'+kernel_info(value)
        if value['reboot']:summary+='   ·   Reboot required'
        count=sum(bool(item[3]) for item in packages)
        summary+='\n'+(value['warning'] or f'{count} package(s) with available updates')
        named=found if scanned['on'] else program_rows(packages)
        if named:summary+='\nPrograms   '+format_programs(named)
        info.configure(text=summary)
        release.configure(text='Checking official release feed…')
        render()
        def show_release():
            if token!=table.detail_token or not panel.winfo_exists():return
            if value['distro'] in pending_feeds:panel.after(150,show_release)
            else:release.configure(text=release_text(value))
        show_release()
    table.bind_wheel(panel,set(grids.values()))
    table.layout_panel()
    retain_master_key()
    try:threading.Thread(target=detail_query,args=(server,row,results,private),daemon=True).start()
    except Exception:
        release_master_key()
        raise
    receive()

def _shortcut(link, target, folder):
    safe=lambda value: str(value).replace("'", "''")
    command=(" $sh=New-Object -ComObject WScript.Shell; $sc=$sh.CreateShortcut('"+safe(link)+"');"
             " $sc.TargetPath='"+safe(target)+"'; $sc.WorkingDirectory='"+safe(folder)+"';"
             " $sc.Description='UpdateDesk "+VERSION+"'; $sc.Save()")
    sp.run(['powershell','-NoProfile','-WindowStyle','Hidden','-Command',command],
           check=False, creationflags=sp.CREATE_NO_WINDOW)

_ASSET_HOSTS=frozenset({
    'github.com','api.github.com','objects.githubusercontent.com',
    'release-assets.githubusercontent.com','github-releases.githubusercontent.com'})
_update_auth=[]
_update_closing=False
_update_wait_logged=False
_UNLOCK_TITLES=frozenset({'Unlock update key','Confirm update key'})

def _grab_toplevel():
    try:current=root.grab_current()
    except Exception:return None
    if not current:return None
    try:top=current.winfo_toplevel()
    except Exception:return None
    if top is None or top is root:return None
    try:
        if not int(top.winfo_exists()):return None
    except Exception:return None
    return top

def dismiss_blocking_dialogs(unlock_only=True):
    # shortcut: destroys at most 6 grabbed windows, a dialog we did not open stays up
    global _update_closing
    closed=False
    for _ in range(6):
        top=_grab_toplevel()
        if top is None:break
        try:title=top.title()
        except Exception:title=''
        if unlock_only and title not in _UNLOCK_TITLES:break
        if title in _UNLOCK_TITLES:_update_closing=True
        with contextlib.suppress(Exception):top.destroy()
        closed=True
    return closed

def finish_app_update(tries=0):
    # root.quit inside a passphrase dialog only ends that dialog, so the program stays open.
    if _grab_toplevel() is not None and tries<6:
        dismiss_blocking_dialogs(False)
        root.after(100,lambda n=tries+1:finish_app_update(n))
        return
    # quit() leaves a running check alive, and that keeps UpdateDesk.exe locked so the new one never starts.
    os._exit(0)

def parse_app_version(text):
    text=str(text).strip()
    if text[:1] in 'vV':text=text[1:]
    if not re.fullmatch(r'\d+(?:\.\d+){1,3}',text):return None
    return nums(text)

def release_is_newer(tag):
    remote,local=parse_app_version(tag),parse_app_version(VERSION)
    return bool(remote and local and remote>local)

def urgent_notice(body):
    # A release can carry one short note. The line Urgent: starts it, and a blank line ends it.
    if not isinstance(body,str):return ''
    lines=body.replace('\r\n','\n').replace('\r','\n').split('\n')
    taking=False
    picked=[]
    for line in lines:
        if not taking:
            if line.strip()=='Urgent:':taking=True
            continue
        if not line.strip():break
        picked.append(''.join(ch for ch in line.strip() if ch=='\t' or ord(ch)>=32))
    return ' '.join(part for part in picked if part)[:500]

def release_manifest(exe):
    digest=hashlib.sha256(exe).hexdigest().upper()
    return f'UpdateDesk.exe SHA256 {digest}\n'.encode('ascii')

def manifest_digest(manifest):
    if not isinstance(manifest,(bytes,bytearray)):raise RuntimeError('The release manifest was refused.')
    line=bytes(manifest)
    if line.endswith(b'\n'):line=line[:-1]
    if b'\n' in line or len(line)!=86:raise RuntimeError('The release manifest was refused.')
    name,algo,digest=line.split(b' ') if line.count(b' ')==2 else (b'',b'',b'')
    if name!=b'UpdateDesk.exe' or algo!=b'SHA256':raise RuntimeError('The release manifest was refused.')
    try:text=digest.decode('ascii')
    except UnicodeDecodeError:raise RuntimeError('The release manifest was refused.') from None
    if not re.fullmatch(r'[0-9A-F]{64}',text):raise RuntimeError('The release manifest was refused.')
    return text

def _release_signature(signature):
    if isinstance(signature,str):signature=signature.encode('ascii')
    if not isinstance(signature,(bytes,bytearray)):raise RuntimeError('The release signature was refused.')
    try:raw=base64.b64decode(bytes(signature).strip(),validate=True)
    except Exception:raise RuntimeError('The release signature was refused.') from None
    if len(raw)!=64:raise RuntimeError('The release signature was refused.')
    return raw

def verify_release(exe,manifest,signature,public=None):
    if not isinstance(exe,(bytes,bytearray)) or not bytes(exe).startswith(b'MZ'):
        raise RuntimeError('The downloaded update did not match the published file.')
    raw=_release_signature(signature)
    try:pub=bytes.fromhex(public or RELEASE_PUBLIC)
    except ValueError:raise RuntimeError('The release signature was refused.') from None
    try:Ed25519PublicKey.from_public_bytes(pub).verify(raw,bytes(manifest))
    except Exception:raise RuntimeError('The release signature was refused.') from None
    if hashlib.sha256(exe).hexdigest().upper()!=manifest_digest(manifest):
        raise RuntimeError('The downloaded update did not match the published hash.')

def _release_asset(release,name,low,high):
    match=next((asset for asset in release.get('assets') or []
                if isinstance(asset,dict) and asset.get('name')==name),None)
    missing='The newer release has no UpdateDesk.exe download.' if name=='UpdateDesk.exe' else 'The newer release has no signed hash.'
    if not match:raise RuntimeError(missing)
    size,url=match.get('size'),match.get('url') or ''
    if type(size) is not int or not low<=size<=high:raise RuntimeError('The update file size was refused.')
    parts=urllib.parse.urlparse(url)
    if parts.scheme!='https' or (parts.hostname or '').lower()!='api.github.com':
        raise RuntimeError('The update link is not from GitHub.')
    if not parts.path.startswith('/repos/yocke/UpdateDesk/releases/assets/'):
        raise RuntimeError('The update link is not this repository.')
    return url,size

def pick_update_asset(release):
    if not isinstance(release,dict):raise RuntimeError('Unexpected GitHub response.')
    tag=release.get('tag_name') or ''
    if not release_is_newer(tag):return None
    exe=_release_asset(release,'UpdateDesk.exe',1_000_000,80_000_000)
    manifest=_release_asset(release,'manifest.txt',87,87)
    signature=_release_asset(release,'manifest.txt.sig',88,89)
    return tag,exe[0],exe[1],manifest[0],manifest[1],signature[0],signature[1]

class _GitHubRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        parts=urllib.parse.urlparse(newurl)
        host=(parts.hostname or '').lower()
        if parts.scheme!='https' or host not in _ASSET_HOSTS:
            raise RuntimeError('Update download was redirected off GitHub.')
        new=urllib.request.Request(newurl,headers={'User-Agent':'UpdateDesk','Accept':'application/octet-stream'})
        old=(urllib.parse.urlparse(req.get_full_url()).hostname or '').lower()
        if host==old:
            auth=req.get_header('Authorization')
            if auth:new.add_header('Authorization',auth)
        return new

def _github_opener():
    return urllib.request.build_opener(_GitHubRedirect)

def _github_headers(token,accept):
    headers={'User-Agent':'UpdateDesk','Accept':accept}
    if token:headers['Authorization']='Bearer '+token
    return headers

def github_get(url,token,accept,limit):
    req=urllib.request.Request(url,headers=_github_headers(token,accept))
    try:
        with _github_opener().open(req,timeout=30) as response:
            final=urllib.parse.urlparse(response.geturl())
            if final.scheme!='https' or (final.hostname or '').lower() not in _ASSET_HOSTS:
                raise RuntimeError('Update download left GitHub.')
            data=response.read(limit+1)
    except urllib.error.HTTPError as exc:
        if exc.code==401:raise RuntimeError('GitHub rejected the saved token.') from None
        if exc.code==403:raise RuntimeError('GitHub refused the update check.') from None
        if exc.code==404:raise RuntimeError('No published UpdateDesk release was found.') from None
        raise RuntimeError('GitHub update check failed ('+str(exc.code)+').') from None
    except RuntimeError:raise
    except Exception as exc:
        raise RuntimeError('Could not reach GitHub. '+(str(exc) or type(exc).__name__)) from None
    if len(data)>limit:raise RuntimeError('GitHub response was too large.')
    return data

def fetch_latest_release(token):
    raw=github_get('https://api.github.com/repos/yocke/UpdateDesk/releases/latest',token,
                   'application/vnd.github+json',1_000_000)
    try:release=json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError('GitHub returned an unreadable release list.') from exc
    if not isinstance(release,dict):raise RuntimeError('Unexpected GitHub response.')
    return pick_update_asset(release),urgent_notice(release.get('body'))

def download_update(token,url,size,progress=None):
    # Stream the file so the window can show how much has arrived.
    req=urllib.request.Request(url,headers=_github_headers(token,'application/octet-stream'))
    try:
        with _github_opener().open(req,timeout=30) as response:
            final=urllib.parse.urlparse(response.geturl())
            if final.scheme!='https' or (final.hostname or '').lower() not in _ASSET_HOSTS:
                raise RuntimeError('Update download left GitHub.')
            chunks=[]
            got=0
            shown=-1
            while got<size:
                block=response.read(min(256*1024,size-got))
                if not block:break
                chunks.append(block)
                got+=len(block)
                if progress:
                    pct=got*100//size
                    if pct!=shown:
                        shown=pct
                        progress(got,size)
            data=b''.join(chunks)
    except urllib.error.HTTPError as exc:
        if exc.code==401:raise RuntimeError('GitHub rejected the saved token.') from None
        if exc.code==403:raise RuntimeError('GitHub refused the update check.') from None
        if exc.code==404:raise RuntimeError('No published UpdateDesk release was found.') from None
        raise RuntimeError('GitHub update check failed ('+str(exc.code)+').') from None
    except RuntimeError:raise
    except Exception as exc:
        raise RuntimeError('Could not reach GitHub. '+(str(exc) or type(exc).__name__)) from None
    if len(data)!=size or not data.startswith(b'MZ'):
        raise RuntimeError('The downloaded update did not match the published file.')
    return data

def load_github_token():
    if not github_token_path.is_file():return ''
    try:text=protect(github_token_path.read_bytes(),True).decode('utf-8')
    except Exception:return ''
    return text if re.fullmatch(r'[\x21-\x7e]{20,255}',text) else ''

def save_github_token(token):
    token=token.strip()
    if not re.fullmatch(r'[\x21-\x7e]{20,255}',token):
        raise RuntimeError('That does not look like a GitHub token.')
    plain=token.encode('utf-8')
    blob=protect(plain)
    if protect(blob,True)!=plain:raise RuntimeError('Could not encrypt the GitHub token.')
    partial=github_token_path.with_name('github.'+secrets.token_hex(4)+'.partial')
    try:
        with open(partial,'wb') as handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        restrict_file(partial)
        os.replace(partial,github_token_path)
        restrict_file(github_token_path)
    except Exception:
        with contextlib.suppress(OSError):partial.unlink()
        raise

def forget_github_token():
    with contextlib.suppress(OSError):github_token_path.unlink()

def app_update_worker(token):
    try:found,notice=fetch_latest_release(token)
    except RuntimeError as exc:
        message=str(exc)
        if message.startswith('GitHub rejected'):forget_github_token()
        # A public repository answers without a token. A hidden one looks missing.
        if not token and message.startswith('No published'):
            events.put(('app-update-auth',))
            return
        _update_auth.clear()
        events.put(('app-update-error',message))
        return
    if not found and not notice:
        _update_auth.clear()
        return
    events.put(('app-update',found,notice))

def _notice_file():
    return Path(os.environ.get('LOCALAPPDATA') or Path.home())/'UpdateDesk'/'notice.txt'

def unseen_notice(text):
    if not text:return False
    try:return _notice_file().read_text(encoding='utf-8')!=text
    except OSError:return True

def remember_notice(text):
    path=_notice_file()
    try:
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(text,encoding='utf-8')
    except OSError:pass

def present_urgent(notice):
    if not unseen_notice(notice):return
    msg.showinfo('UpdateDesk',notice)
    remember_notice(notice)

def present_app_update(tag,url,size,manifest_url,manifest_size,sig_url,sig_size,notice='',deferred=False):
    global _update_closing,_update_wait_logged
    if not _update_auth:return
    if _grab_toplevel() is not None:
        # Asking under the passphrase window makes Cancel look like No and traps the later quit.
        if dismiss_blocking_dialogs(True) or not deferred:
            root.after(150,lambda t=tag,u=url,n=size,mu=manifest_url,ms=manifest_size,su=sig_url,ss=sig_size,note=notice:present_app_update(t,u,n,mu,ms,su,ss,note,True))
            return
        if not _update_wait_logged:
            _update_wait_logged=True
            with contextlib.suppress(Exception):
                write('Close the open window so the UpdateDesk update can continue.')
        root.after(500,lambda t=tag,u=url,n=size,mu=manifest_url,ms=manifest_size,su=sig_url,ss=sig_size,note=notice:present_app_update(t,u,n,mu,ms,su,ss,note,True))
        return
    _update_wait_logged=False
    question=f'UpdateDesk {tag} is available. You have {VERSION}.\n\nDownload and install it now?\nUpdateDesk will close and reopen.'
    if notice:question=notice+'\n\n'+question
    if not msg.askyesno('UpdateDesk update',question,default='no'):
        if notice:remember_notice(notice)
        _update_auth.clear()
        _update_closing=False
        return
    if notice:remember_notice(notice)
    if not getattr(sys,'frozen',False):
        _update_auth.clear()
        msg.showinfo('UpdateDesk update',
            f'UpdateDesk {tag} is published.\nThis window is the editable copy, so it was not replaced.\n'
            f'https://github.com/yocke/UpdateDesk/releases/tag/{urllib.parse.quote(tag)}')
        return
    token=_update_auth[0] if _update_auth else ''
    def report(got,total):
        events.put(('app-update-progress',got,total))
    def work():
        try:
            manifest=github_get(manifest_url,token,'application/octet-stream',manifest_size)
            if len(manifest)!=manifest_size:raise RuntimeError('The release manifest was refused.')
            signature=github_get(sig_url,token,'application/octet-stream',sig_size)
            if len(signature)!=sig_size:raise RuntimeError('The release signature was refused.')
            blob=download_update(token,url,size,report)
            verify_release(blob,manifest,signature)
            _update_auth.clear()
            events.put(('app-update-ready',blob))
        except Exception as exc:
            _update_auth.clear()
            events.put(('app-update-error',str(exc) or type(exc).__name__))
    show_update_progress(0,size)
    write('Downloading UpdateDesk '+tag+'…')
    threading.Thread(target=work,daemon=True).start()

_APPLY_PS="""param([int]$WaitPid, [int]$ParentPid, [string]$NewExe, [string]$Dest)
$ErrorActionPreference = 'Stop'
function Wait-PidGone([int]$ProcId) {
  if ($ProcId -le 0) { return }
  for ($i = 0; $i -lt 80; $i++) {
    if (-not (Get-Process -Id $ProcId -ErrorAction SilentlyContinue)) { return }
    Start-Sleep -Milliseconds 250
  }
}
try {
  Wait-PidGone $WaitPid
  Wait-PidGone $ParentPid
  # The old copy's temporary folder is already gone. Start this file as a new program.
  $env:PYINSTALLER_RESET_ENVIRONMENT = '1'
  $moved = $false
  for ($i = 0; $i -lt 40; $i++) {
    try {
      Move-Item -LiteralPath $NewExe -Destination $Dest -Force
      $moved = $true
      break
    } catch {
      Start-Sleep -Milliseconds 500
    }
  }
  if (-not $moved) {
    Start-Process -FilePath $NewExe -WorkingDirectory (Split-Path -Parent $NewExe)
    Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
    return
  }
  Start-Process -FilePath $Dest -WorkingDirectory (Split-Path -Parent $Dest)
  Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
} catch {
  Add-Type -AssemblyName System.Windows.Forms
  [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'UpdateDesk') | Out-Null
}
"""
_REMOVE_PS="""param([int]$WaitPid, [int]$ParentPid, [string]$InstallDir, [string]$DesktopLink, [string]$StartLink, [string]$SettingsDir)
$ErrorActionPreference = 'Stop'
function Wait-PidGone([int]$ProcId) {
  if ($ProcId -le 0) { return }
  for ($i = 0; $i -lt 80; $i++) {
    if (-not (Get-Process -Id $ProcId -ErrorAction SilentlyContinue)) { return }
    Start-Sleep -Milliseconds 250
  }
}
function Full([string]$Path) {
  if (-not $Path) { return '' }
  return [IO.Path]::GetFullPath($Path).TrimEnd('\\')
}
function Remove-ExactDir([string]$Path, [string]$Expected) {
  $full = Full $Path
  $want = Full $Expected
  if (-not $full -or $full.ToLowerInvariant() -ne $want.ToLowerInvariant()) { return }
  $reason = $null
  for ($i = 0; $i -lt 40; $i++) {
    if (-not (Test-Path -LiteralPath $full)) { return }
    try {
      Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction Stop
      return
    } catch { $reason = $_.Exception.Message; Start-Sleep -Milliseconds 500 }
  }
  if ($reason) { throw "Could not delete ${full}. $reason" }
  throw "Could not delete $full"
}
function Remove-ExactLink([string]$Path) {
  $full = Full $Path
  if (-not $full -or [IO.Path]::GetFileName($full) -ne 'UpdateDesk.lnk') { return }
  $allowed = @(
    (Full (Join-Path $env:USERPROFILE 'Desktop\\UpdateDesk.lnk')),
    (Full (Join-Path ([Environment]::GetFolderPath('Desktop')) 'UpdateDesk.lnk')),
    (Full (Join-Path $env:APPDATA 'Microsoft\\Windows\\Start Menu\\Programs\\UpdateDesk.lnk'))
  )
  if ($allowed -notcontains $full) { return }
  if (Test-Path -LiteralPath $full) { Remove-Item -LiteralPath $full -Force }
}
try {
  # The shortcut starts in the install folder. Leave it or Windows will not delete that folder.
  Set-Location -LiteralPath ([IO.Path]::GetTempPath())
  Wait-PidGone $WaitPid
  Wait-PidGone $ParentPid
  Remove-ExactDir $InstallDir (Join-Path $env:LOCALAPPDATA 'UpdateDesk')
  Remove-ExactLink $DesktopLink
  Remove-ExactLink $StartLink
  if ($SettingsDir) { Remove-ExactDir $SettingsDir (Join-Path $env:USERPROFILE '.ssh\\updatedesk') }
  Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
} catch {
  Add-Type -AssemblyName System.Windows.Forms
  [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'UpdateDesk') | Out-Null
}
"""

def _boot_parent_pid():
    # The installed program's starter keeps UpdateDesk.exe locked until it exits.
    if not getattr(sys,'frozen',False):return 0
    parent=os.getppid()
    if not parent or parent==os.getpid():return 0
    import ctypes
    kernel=ctypes.windll.kernel32
    kernel.OpenProcess.restype=ctypes.c_void_p
    kernel.OpenProcess.argtypes=[ctypes.c_uint,ctypes.c_bool,ctypes.c_uint]
    kernel.QueryFullProcessImageNameW.restype=ctypes.c_bool
    kernel.QueryFullProcessImageNameW.argtypes=[ctypes.c_void_p,ctypes.c_uint,ctypes.c_wchar_p,ctypes.POINTER(ctypes.c_ulong)]
    kernel.CloseHandle.argtypes=[ctypes.c_void_p]
    handle=kernel.OpenProcess(0x1000,False,parent)
    if not handle:return 0
    try:
        size=ctypes.c_ulong(32768)
        buf=ctypes.create_unicode_buffer(size.value)
        if not kernel.QueryFullProcessImageNameW(handle,0,buf,ctypes.byref(size)):return 0
        if Path(buf.value).name.lower()!='updatedesk.exe':return 0
        return parent
    finally:
        kernel.CloseHandle(handle)

def show_update_progress(got,total):
    if not update_row.winfo_ismapped():
        update_row.pack(fill='x',padx=18,pady=(0,6),before=log)
    update_bar.configure(maximum=max(total,1),value=min(got,total))
    update_label.configure(text=f'Downloading update   {got/1048576:.1f} of {total/1048576:.1f} MB')

def hide_update_progress():
    with contextlib.suppress(Exception):
        if update_row.winfo_ismapped():update_row.pack_forget()

def stage_update(blob):
    # shortcut: replaces only the installed exe after this process exits, source runs are not replaced
    dest_dir=Path(os.environ.get('LOCALAPPDATA') or Path.home())/'UpdateDesk'
    dest_dir.mkdir(parents=True,exist_ok=True)
    dest=dest_dir/'UpdateDesk.exe'
    staged=dest_dir/'UpdateDesk.new.exe'
    partial=dest_dir/('UpdateDesk.new.'+secrets.token_hex(4)+'.partial')
    try:
        with open(partial,'wb') as handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(partial,staged)
    except Exception:
        with contextlib.suppress(OSError):partial.unlink()
        raise
    script=dest_dir/'apply-update.ps1'
    script.write_text(_APPLY_PS,encoding='utf-8-sig')
    # DETACHED_PROCESS starts PowerShell and exits before the script runs, so the new exe is never swapped in.
    powershell=Path(os.environ.get('SystemRoot') or r'C:\Windows')/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    command=[str(powershell) if powershell.is_file() else 'powershell','-NoProfile','-ExecutionPolicy','Bypass','-File',str(script),
             '-WaitPid',str(os.getpid()),'-ParentPid',str(_boot_parent_pid()),
             '-NewExe',str(staged),'-Dest',str(dest)]
    flags=sp.CREATE_NEW_PROCESS_GROUP|sp.CREATE_NO_WINDOW|sp.CREATE_BREAKAWAY_FROM_JOB
    quiet=dict(close_fds=True,stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    try:sp.Popen(command,creationflags=flags,**quiet)
    except OSError:
        flags=sp.CREATE_NEW_PROCESS_GROUP|sp.CREATE_NO_WINDOW
        sp.Popen(command,creationflags=flags,**quiet)

def ask_update_token():
    try:
        token=prompt('GitHub updates',
            'GitHub hid the UpdateDesk releases.\n'
            'Paste a token that can read github.com/yocke/UpdateDesk.\n'
            'It is saved encrypted on this PC and is left out of backups.\n'
            'Cancel skips this check.',masked=True).strip()
        save_github_token(token)
    except RuntimeError as exc:
        if str(exc)=='Cancelled.':return
        msg.showerror('UpdateDesk update',str(exc) or type(exc).__name__)
        return
    except Exception as exc:
        write('Update check skipped. '+(str(exc) or type(exc).__name__))
        return
    _update_auth[:]=[token]
    threading.Thread(target=app_update_worker,args=(token,),daemon=True).start()

def offer_app_update():
    # Public releases need no token. A saved token is used only when GitHub hides the repository.
    try:token=load_github_token()
    except Exception:token=''
    _update_auth[:]=[token]
    threading.Thread(target=app_update_worker,args=(token,),daemon=True).start()

def ensure_local_install():
    # The downloaded program copies itself once, then opens from the installed copy.
    if not getattr(sys, 'frozen', False):return
    dest_dir=Path(os.environ.get('LOCALAPPDATA') or Path.home())/'UpdateDesk'
    dest=dest_dir/'UpdateDesk.exe'
    me=Path(sys.executable).resolve()
    try:
        if dest.exists() and me.samefile(dest):return
    except OSError:pass
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:shutil.copy2(me, dest)
    except OSError as exc:
        root=tk.Tk()
        root.withdraw()
        msg.showerror('UpdateDesk','Could not install UpdateDesk at '+str(dest)+'.\n'+
            (str(exc) or type(exc).__name__)+'\nClose UpdateDesk if it is already open, then try again.',parent=root)
        root.destroy()
        raise SystemExit
    desktop=Path.home()/'Desktop'
    if desktop.is_dir():_shortcut(desktop/'UpdateDesk.lnk', dest, dest_dir)
    start=Path(os.environ.get('APPDATA') or Path.home()/'AppData'/'Roaming')/'Microsoft'/'Windows'/'Start Menu'/'Programs'
    if start.is_dir():_shortcut(start/'UpdateDesk.lnk', dest, dest_dir)
    flags=sp.DETACHED_PROCESS|sp.CREATE_NEW_PROCESS_GROUP|sp.CREATE_BREAKAWAY_FROM_JOB
    try:sp.Popen([str(dest)], cwd=str(dest_dir), close_fds=True, creationflags=flags)
    except OSError:
        sp.Popen([str(dest)], cwd=str(dest_dir), close_fds=True,
                 creationflags=sp.DETACHED_PROCESS|sp.CREATE_NEW_PROCESS_GROUP)
    raise SystemExit

def remove_server_helper(host,port,pin,user,name):
    if not pin or client_pin(pin):raise RuntimeError('Verify the server host key in Edit first.')
    if not user:
        user=prompt('Remove helper','Administrator username for '+name+' (use Edit to save it)').strip()
    if not valid_admin(user) or user=='aptcheck':
        raise RuntimeError('Choose a separate administrator username in Edit.')
    with connect(host,port,pin) as (t,_):
        password=admin_auth(t,user,name)
        folder='/tmp/updatedesk-'+secrets.token_hex(16)
        try:
            with t.open_sftp_client() as ftp:
                ftp.mkdir(folder,mode=0o700)
                try:
                    ftp.put(str(APP_DIR/'install.py'),folder+'/install.py')
                    code,out=run_channel(t,"sudo -S -p 'UD_SUDO_PASSWORD>' -- /usr/bin/python3 -I "+folder+"/install.py --remove",
                                         user+'@'+name,True,sudo_password=password)
                finally:
                    with contextlib.suppress(OSError):ftp.remove(folder+'/install.py')
                    with contextlib.suppress(OSError):ftp.rmdir(folder)
        finally:password=None
    if code:raise RuntimeError(out or 'Helper removal failed.')

def remove_helpers_then_program(names,wipe):
    failed=[]
    try:
        for index,name in enumerate(names,1):
            events.put((name,f'Removing helper ({index}/{len(names)})',''))
            try:
                if name in reboots:raise RuntimeError('Wait for this server to restart.')
                host,port,pin=servers[name][:3]
                remove_server_helper(host,port,pin,admin_for(name),name)
                events.put((name,'Helper removed',''))
            except Exception as exc:
                failed.append(name)
                events.put((name,'Helper not removed',str(exc) or type(exc).__name__))
        if failed:
            try:prompt('Remove UpdateDesk',str(len(failed))+' server(s) were left unchanged. Remove UpdateDesk from this PC anyway?',confirm=True)
            except RuntimeError:
                events.put(('uninstall-stop',))
                return
        events.put(('uninstall-local',wipe))
    except Exception as exc:
        report('Removal stopped. '+(str(exc) or type(exc).__name__))
        events.put(('uninstall-stop',))

def begin_local_uninstall(wipe):
    install=Path(os.environ.get('LOCALAPPDATA') or Path.home())/'UpdateDesk'
    desktop=Path.home()/'Desktop'/'UpdateDesk.lnk'
    start=Path(os.environ.get('APPDATA') or Path.home()/'AppData'/'Roaming')/'Microsoft'/'Windows'/'Start Menu'/'Programs'/'UpdateDesk.lnk'
    script=Path(os.environ.get('TEMP') or os.environ.get('TMP') or str(Path.home()))/'UpdateDesk-remove.ps1'
    script.write_text(_REMOVE_PS,encoding='utf-8-sig')
    powershell=Path(os.environ.get('SystemRoot') or r'C:\Windows')/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    command=[str(powershell) if powershell.is_file() else 'powershell','-NoProfile','-ExecutionPolicy','Bypass','-File',str(script),
             '-WaitPid',str(os.getpid()),'-ParentPid',str(_boot_parent_pid()),
             '-InstallDir',str(install),'-DesktopLink',str(desktop),'-StartLink',str(start),
             '-SettingsDir',str(base if wipe else '')]
    flags=sp.CREATE_NEW_PROCESS_GROUP|sp.CREATE_NO_WINDOW|sp.CREATE_BREAKAWAY_FROM_JOB
    quiet=dict(cwd=str(script.parent),close_fds=True,stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    try:
        try:sp.Popen(command,creationflags=flags,**quiet)
        except OSError:
            flags=sp.CREATE_NEW_PROCESS_GROUP|sp.CREATE_NO_WINDOW
            sp.Popen(command,creationflags=flags,**quiet)
    except OSError as exc:
        msg.showerror('Remove UpdateDesk','Could not start removal.\n'+(str(exc) or type(exc).__name__))
        return
    os._exit(0)

def remove_one_helper(name):
    try:
        if name in reboots:raise RuntimeError('Wait for this server to restart.')
        host,port,pin=servers[name][:3]
        remove_server_helper(host,port,pin,admin_for(name),name)
        events.put((name,'Helper removed',''))
    except Exception as exc:
        events.put((name,'Helper not removed',str(exc) or type(exc).__name__))
    finally:events.put(None)

def remove_helper_selected():
    names=table.selection()
    if len(names)!=1:return msg.showinfo('Remove helper','Select one server first.')
    name=names[0]
    if name in reboots:return msg.showinfo('Remove helper','Wait for this server to restart.')
    if not msg.askyesno('Remove helper',
        'Remove the helper script, the aptcheck update user, and /var/lib/aptcheck from '+name+'?\n\nChoose Yes to remove them. Choose No to keep them. UpdateDesk uses the administrator account. Older helper scripts that still belong to aptcheck are removed too.',
        icon='warning',default='no'):return
    set_busy(True)
    threading.Thread(target=remove_one_helper,args=(name,),daemon=True).start()

def unlock_and_show():
    try:get_master_key()
    except Exception as exc:
        reason=str(exc) or type(exc).__name__
        startup_unlock_failed(reason)
        return
    start('check',True,True)

def uninstall_program():
    # shortcut: server removal runs first, then only the install folder, the two shortcuts, and .ssh\\updatedesk when asked
    if not msg.askyesno('Remove UpdateDesk',
        'Remove UpdateDesk from this PC?\n\nThe desktop shortcut, the Start menu shortcut, and the installed program are deleted. This window closes.',
        icon='warning',default='no'):return
    names=tuple(servers)
    drop_helpers=False
    if names and msg.askyesno('Helper on the servers',
        'Remove the helper script, the aptcheck update user, and /var/lib/aptcheck from '+str(len(names))+' saved server(s)?\n\nChoose Yes to remove them. Choose No to keep them on the servers. UpdateDesk uses each administrator account. Older helper scripts that still belong to aptcheck are removed too.',
        icon='warning',default='no'):
        drop_helpers=True
    wipe=msg.askyesno('Saved servers',
        'Also delete the saved server list and update key on this PC?\n\nA backup file you already saved is kept. Limited logins that were not removed above stay on the servers.',
        icon='warning',default='no')
    if drop_helpers:
        set_busy(True)
        threading.Thread(target=remove_helpers_then_program,args=(names,wipe),daemon=True).start()
        return
    begin_local_uninstall(wipe)

BUTTON_TIPS={
    'Add server':'Add a Debian or Ubuntu server, create its limited login, and install the helper script in the same step. You enter the administrator as name@address, then type that password. The server key is saved. A later connection stops if that key changes.',
    'Set up selected':'Set up the selected server again, or replace its helper. You confirm first. The administrator password is asked once and is also used for sudo if the helper must change.',
    'Update setup on all':'Refresh the helper on every saved server that is not turned off. UpdateDesk asks for each administrator name, then for a password only when that server needs a new helper.',
    'Edit':'Change the address, display name, saved fingerprint, or administrator name for the selected server. This updates the list on this PC and does not connect.',
    'Forget':'Remove each selected server from this PC. UpdateDesk asks once per server. The limited login on the server is left in place.',
    'Save backup':'Save the update key and the server list into one file for another PC or a new Windows install. Passwords are not included. You need the update-key passphrase.',
    'Check all':'Look for updates on every saved server that is not turned off. Nothing is installed or removed.',
    'Check selected':'Look for updates on the selected servers. Ctrl+A selects every server. Hold Shift and click to select a range. Nothing is installed or removed. Turned-off servers are left out.',
    'Disable':'Leave the selected servers in the list and out of checks, installs, cleanup, reboot, and Update setup on all. Select them and click Enable to include them again.',
    'Install updates':'Install waiting updates on the selected servers after you confirm. Services there may restart. A new kernel is added only when every new package belongs to the kernel.',
    'Preview cleanup':'Show unused packages and old downloads on each selected server. Nothing is removed until you confirm. That list expires after five minutes.',
    'Reboot':'Restart the selected server after you confirm. UpdateDesk asks for the administrator password, watches for up to ten minutes, then checks for updates again.',
    'Restore backup':'Load a backup file onto this PC. You type the same update-key passphrase. If this PC already has a key or server list, UpdateDesk asks before it replaces them.',
    'Stop waiting':'Stop watching the restart of the selected server. The restart on the server continues. Other servers are not affected.',
    'Remove program':'Remove UpdateDesk from this PC. You choose whether to keep or remove the helper, the aptcheck user, and /var/lib/aptcheck on the saved servers. Shortcuts are deleted and this window closes. The saved list and update key are removed only if you say yes.',
    'Remove helper':'Remove the helper script, the aptcheck user, and /var/lib/aptcheck from the selected server. UpdateDesk uses the administrator account. Older helpers that still belong to aptcheck are included.',
    'License':'Open the MIT license and the library notices on GitHub. UpdateDesk\'s own program is MIT. Each library keeps its own license.',
    'Appearance':'Switch the window between the black theme and the white theme. UpdateDesk remembers the choice on this PC.',
}
_tip=None
_tip_hide=None

def hide_tip():
    global _tip,_tip_hide
    if _tip_hide is not None:
        with contextlib.suppress(Exception):root.after_cancel(_tip_hide)
        _tip_hide=None
    if _tip is not None:
        with contextlib.suppress(Exception):_tip.destroy()
        _tip=None

def _schedule_hide():
    global _tip_hide
    if _tip_hide is not None:return
    try:_tip_hide=root.after(250,hide_tip)
    except Exception:hide_tip()

def _cancel_hide():
    global _tip_hide
    if _tip_hide is None:return
    with contextlib.suppress(Exception):root.after_cancel(_tip_hide)
    _tip_hide=None

def tip_origin(x,y,widget_h,tip_w,tip_h,bounds_w,bounds_h):
    left,top=x,y+widget_h+6
    if left+tip_w>bounds_w-8:left=max(8,bounds_w-tip_w-8)
    if top+tip_h>bounds_h-8:top=max(8,y-tip_h-6)
    return left,top

def _widget_in_window(widget):
    # Screen coordinates jump to the primary monitor. Offsets inside the window do not.
    x=y=0
    current=widget
    while current is not root:
        x+=current.winfo_x()
        y+=current.winfo_y()
        name=current.winfo_parent()
        if not name:break
        current=current.nametowidget(name)
    return x,y

def show_tip(widget,text):
    global _tip
    hide_tip()
    if not widget.winfo_exists():return
    tip=tk.Frame(root,bg=ACCENT,padx=1,pady=1)
    label=tk.Label(tip,text=text,justify='left',bg=FIELD,fg=INK,
                   font=('Segoe UI',9),wraplength=340,padx=10,pady=7)
    label.pack()
    for part in (tip,label):
        part.bind('<Enter>',lambda _e:_cancel_hide())
        part.bind('<Leave>',lambda _e:_schedule_hide())
    tip.update_idletasks()
    x,y=_widget_in_window(widget)
    x,y=tip_origin(x,y,widget.winfo_height(),tip.winfo_reqwidth(),tip.winfo_reqheight(),root.winfo_width(),root.winfo_height())
    tip.place(x=x,y=y)
    tip.lift()
    _tip=tip

def attach_tip(widget,text):
    def schedule(_event=None):
        _cancel_hide()
        job=getattr(widget,'_tip_job',None)
        if job:
            with contextlib.suppress(Exception):widget.after_cancel(job)
        widget._tip_job=widget.after(400,lambda:show_tip(widget,text))
    def leave(_event=None):
        job=getattr(widget,'_tip_job',None)
        if job:
            with contextlib.suppress(Exception):widget.after_cancel(job)
            widget._tip_job=None
        _schedule_hide()
    widget.bind('<Enter>',schedule)
    widget.bind('<Leave>',leave)
    widget.bind('<ButtonPress>',leave)

def _black_buttonbox(self):
    box=ttk.Frame(self)
    ok=ttk.Button(box,text='OK',width=10,command=self.ok)
    ok.pack(side='left',padx=5,pady=5)
    ttk.Button(box,text='Cancel',width=10,command=self.cancel).pack(side='left',padx=5,pady=5)
    self.bind('<Return>',self.ok)
    self.bind('<Escape>',self.cancel)
    box.pack()

def theme_file():
    return Path(os.environ.get('LOCALAPPDATA') or Path.home())/'UpdateDesk'/'theme.txt'

def load_theme():
    try:value=theme_file().read_text(encoding='utf-8').strip()
    except OSError:return 'dark'
    return value if value in THEMES else 'dark'

def save_theme(name):
    path=theme_file()
    try:
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(name+'\n',encoding='utf-8')
    except OSError:pass

def paint_caption(window,dark):
    with contextlib.suppress(Exception):
        import ctypes
        hwnd=ctypes.windll.user32.GetParent(window.winfo_id()) or window.winfo_id()
        flag=ctypes.c_int(1 if dark else 0)
        for attr in (20,19):
            if ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd,attr,ctypes.byref(flag),ctypes.sizeof(flag))==0:break

def apply_theme(window,name,save=True):
    # The vista theme paints white and ignores a dark background. Clam follows the colors below.
    global theme_name,BLACK,INK,FIELD,ACCENT,_caption_bound
    if name not in THEMES:name='dark'
    theme_name=name
    spec=THEMES[name]
    BLACK,INK,FIELD,ACCENT=spec['bg'],spec['ink'],spec['field'],spec['accent']
    COLORS.clear()
    COLORS.update(spec['cells'])
    window.configure(bg=BLACK)
    for pattern,value in (('*Background',BLACK),('*Foreground',INK),('*insertBackground',INK),
                          ('*selectBackground',ACCENT),('*selectForeground','#ffffff')):
        window.option_add(pattern,value)
    style=ttk.Style(window)
    style.theme_use('clam')
    style.configure('.',background=BLACK,foreground=INK,fieldbackground=FIELD,bordercolor=spec['edge'],
                    lightcolor=BLACK,darkcolor=BLACK,troughcolor=BLACK,selectbackground=ACCENT,selectforeground='#ffffff')
    style.configure('TFrame',background=BLACK)
    style.configure('TLabel',background=BLACK,foreground=INK)
    style.configure('TButton',background=spec['button'],foreground=INK,bordercolor=spec['edge'],focusthickness=1,focuscolor=ACCENT,padding=(8,2))
    style.map('TButton',background=[('pressed',ACCENT),('active',spec['press']),('disabled',spec['disabled'])],
              foreground=[('disabled',spec['dim'])])
    style.configure('TEntry',fieldbackground=FIELD,foreground=INK,bordercolor=spec['edge'],insertcolor=INK)
    style.configure('TRadiobutton',background=BLACK,foreground=INK)
    style.map('TRadiobutton',background=[('active',BLACK)])
    style.configure('Treeview',background=BLACK,fieldbackground=BLACK,foreground=INK,bordercolor=spec['edge'])
    style.map('Treeview',background=[('selected',ACCENT)],foreground=[('selected','#ffffff')])
    style.configure('Treeview.Heading',background=spec['head'],foreground=INK,relief='flat',bordercolor=spec['edge'])
    style.map('Treeview.Heading',background=[('active',spec['press'])],foreground=[('active',INK)])
    style.configure('TNotebook',background=BLACK,bordercolor=spec['edge'],tabmargins=(2,4,2,0))
    style.configure('TNotebook.Tab',background=spec['button'],foreground=INK,padding=(12,4),bordercolor=spec['edge'])
    style.map('TNotebook.Tab',background=[('selected',ACCENT),('active',spec['press'])],foreground=[('selected','#ffffff')])
    for kind in ('TScrollbar','Horizontal.TScrollbar','Vertical.TScrollbar'):
        style.configure(kind,background=spec['scroll'],troughcolor=BLACK,bordercolor=BLACK,arrowcolor=INK)
        style.map(kind,background=[('active',spec['press'])])
    style.configure('TProgressbar',background=ACCENT,troughcolor=spec['head'],bordercolor=BLACK)
    def caption(event,dark=spec['caption']):
        target=event.widget
        if target.winfo_class() not in ('Tk','Toplevel'):return
        with contextlib.suppress(Exception):target.configure(bg=THEMES[theme_name]['bg'])
        paint_caption(target,THEMES[theme_name]['caption'])
    if not _caption_bound:
        window.bind_class('Tk','<Map>',caption,add='+')
        window.bind_class('Toplevel','<Map>',caption,add='+')
        _caption_bound=True
    simpledialog.Dialog.buttonbox=_black_buttonbox
    paint_caption(window,spec['caption'])
    with contextlib.suppress(Exception):recolor_status()
    if theme_button is not None:
        with contextlib.suppress(Exception):theme_button.configure(text='Light mode' if name=='dark' else 'Dark mode')
    if save:save_theme(name)

def toggle_theme():
    apply_theme(root,'light' if theme_name=='dark' else 'dark')

def open_license():
    import webbrowser
    webbrowser.open('https://github.com/yocke/UpdateDesk/blob/main/LICENSE')
    webbrowser.open_new_tab('https://github.com/yocke/UpdateDesk/blob/main/NOTICES.txt')

def main():
    global root,servers,table,log,buttons,stop_button,theme_button,list_revealed,off_button
    ensure_local_install()
    try:
        base.mkdir(parents=True,exist_ok=True)
        restrict_folder(base)
    except Exception as exc:
        root=tk.Tk()
        root.withdraw()
        msg.showerror('UpdateDesk',
            'Could not secure the settings folder at '+str(base)+'.\n'+
            (str(exc) or type(exc).__name__)+
            '\nNo saved servers or keys were loaded. Repair the folder permissions and try again.',
            parent=root)
        root.destroy()
        return
    try:servers=load_servers(config,legacy_config)
    except Exception as exc:
        root=tk.Tk()
        root.withdraw()
        msg.showerror('UpdateDesk','Could not load saved servers.\n'+(str(exc) or type(exc).__name__),parent=root)
        root.destroy()
        return
    if servers:list_revealed=False
    root=tk.Tk()
    root.title('UpdateDesk '+VERSION)
    apply_theme(root,load_theme(),save=False)
    root.geometry('1340x860')
    root.minsize(1100,640)
    logo=None
    try:
        logo=tk.PhotoImage(file=str(APP_DIR/'logo.png'))
        try:root.iconbitmap(str(APP_DIR/'logo.ico'))
        except Exception:pass
        root.iconphoto(True, logo)
        root._logo=logo
    except Exception:logo=None
    top=ttk.Frame(root)
    top.pack(fill='x',padx=16,pady=(12,0))
    brand=ttk.Frame(top)
    brand.pack(side='right',padx=(18,0))
    side=ttk.Frame(brand)
    side.pack(side='bottom',anchor='e',pady=(8,0))
    theme_button=ttk.Button(side,text='Light mode' if theme_name=='dark' else 'Dark mode',command=toggle_theme)
    attach_tip(theme_button,BUTTON_TIPS['Appearance'])
    theme_button.pack(side='left',padx=(0,6))
    remove_app=ttk.Button(side,text='Remove program',command=uninstall_program)
    attach_tip(remove_app,BUTTON_TIPS['Remove program'])
    remove_app.pack(side='left')
    ttk.Label(brand,text='UpdateDesk',font=('Segoe UI',18,'bold')).pack(side='right')
    if logo is not None:
        small=logo.subsample(max(1, logo.width()//36))
        root._logo_small=small
        ttk.Label(brand,image=small).pack(side='right',padx=(0,10))
    grid=ttk.Frame(top)
    grid.pack(side='left')
    rows=[
        [('Add server',enroll),('Set up selected',lambda:enroll(True)),('Update setup on all',setup_all),('Edit',edit_server),('Forget',remove),('Save backup',save_backup)],
        [('Check all',lambda:start('check',True)),('Check selected',lambda:start('check')),('Install updates',lambda:start('upgrade')),('Preview cleanup',lambda:start('cleanup')),('Reboot',reboot_selected),('Restore backup',restore_backup)],
    ]
    buttons=[]
    for row,actions in enumerate(rows):
        for col,(title,fn) in enumerate(actions):
            b=ttk.Button(grid,text=title,command=fn)
            b.grid(row=row,column=col,padx=(0,6),pady=2,sticky='ew')
            attach_tip(b,BUTTON_TIPS[title])
            buttons.append(b)
    buttons.append(remove_app)
    cleanup_buttons=ttk.Frame(root)
    remove_helper=ttk.Button(cleanup_buttons,text='Remove helper',command=remove_helper_selected)
    attach_tip(remove_helper,BUTTON_TIPS['Remove helper'])
    remove_helper.grid(row=0,column=0,padx=(0,6),pady=2,sticky='ew')
    license_button=ttk.Button(cleanup_buttons,text='License',command=open_license)
    attach_tip(license_button,BUTTON_TIPS['License'])
    license_button.grid(row=1,column=0,padx=(0,6),pady=2,sticky='ew')
    cleanup_buttons.columnconfigure(0,weight=1)
    buttons.append(remove_helper)
    align_job=[None]
    def place_cleanup_buttons(_event=None):
        if align_job[0] is not None:
            with contextlib.suppress(Exception):root.after_cancel(align_job[0])
        align_job[0]=root.after(40,move_cleanup_buttons)
    def move_cleanup_buttons():
        align_job[0]=None
        if not table.winfo_exists() or not grid.winfo_exists():return
        x=table.winfo_x()
        for col in ('name','ip','os','helper'):
            x+=int(table.column(col,'width'))
        _x,y=_widget_in_window(grid)
        cleanup_buttons.update_idletasks()
        bx,_by=_widget_in_window(brand)
        width=cleanup_buttons.winfo_reqwidth()
        if bx>width and x+width>bx-12:x=bx-width-12
        if getattr(cleanup_buttons,'_at',None)==(x,y):return
        cleanup_buttons._at=(x,y)
        cleanup_buttons.place(x=x,y=y)
    off_button=ttk.Button(grid,text='Disable',command=toggle_servers)
    attach_tip(off_button,BUTTON_TIPS['Disable'])
    off_button.grid(row=0,column=6,padx=(0,6),pady=2,sticky='ew')
    buttons.append(off_button)
    stop_button=ttk.Button(grid,text='Stop waiting',command=stop_selected)
    attach_tip(stop_button,BUTTON_TIPS['Stop waiting'])
    stop_button.grid(row=1,column=6,padx=(0,6),pady=2,sticky='w')
    stop_button.grid_remove()
    table=ServerTable(root)
    table.on_open=details
    for col,w in [('name',145),('ip',160),('os',290),('helper',135),('cleanup',225),('programs',260),('status',330)]:
        table.heading(col,text='OS  ·  Installed → Newer' if col=='os' else col.capitalize(),anchor='w')
        table.column(col,width=w,minwidth={'os':265,'helper':125,'cleanup':195}.get(col,55))
        if col in ('name','ip'):table.heading(col,command=lambda field=col:sort_table(field))
    table.bind('<<TreeviewSelect>>',refresh_controls)
    root.bind_all('<Control-a>',select_all_servers)
    root.bind_all('<Control-A>',select_all_servers)
    table.bind('<Configure>',place_cleanup_buttons,add='+')
    root.bind('<Configure>',place_cleanup_buttons,add='+')
    root.after_idle(move_cleanup_buttons)
    horizontal=ttk.Scrollbar(root,orient='horizontal',command=table.xview)
    table.configure(xscrollcommand=horizontal.set)
    table.pack(fill='both',expand=True,padx=18,pady=(14,0))
    horizontal.pack(fill='x',padx=18,pady=(0,7))
    configure_colors()
    sort_table()
    global update_row,update_label,update_bar
    update_row=ttk.Frame(root)
    update_label=ttk.Label(update_row,text='Downloading update')
    update_label.pack(side='left')
    update_bar=ttk.Progressbar(update_row,mode='determinate',length=420,maximum=100)
    update_bar.pack(side='left',padx=(10,0))
    from tkinter.scrolledtext import ScrolledText
    log=ScrolledText(root,bg='#102635',fg='#d6f4ec',font=('Consolas',10),height=14,wrap='word',padx=12,pady=10)
    log.pack(fill='both',expand=True,padx=18,pady=(0,16))
    write('An arrow in OS marks a newer published release. Click a server to open its details underneath.')
    root.protocol('WM_DELETE_WINDOW',close_window)
    root.after(100,poll)
    root.after(800,offer_app_update)
    if servers and key.is_file():
        write('Enter the update-key passphrase to show the saved servers.')
        root.after_idle(unlock_and_show)
    elif servers:
        write('Startup check skipped. SSH key missing at '+str(key))
    root.mainloop()
if __name__=='__main__':main()
