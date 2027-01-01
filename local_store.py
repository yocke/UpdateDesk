"""Encrypted local settings and private-folder permissions for UpdateDesk."""
import contextlib, ctypes as ct, json, os, re, secrets, time
from ctypes import wintypes as w
from pathlib import Path
from local_vault import protect

_FILE_ALL_ACCESS=0x1F01FF
_DACL_SECURITY_INFORMATION=0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION=0x80000000
_SE_DACL_PROTECTED=0x1000
_SE_DACL_PRESENT=0x0004
_TOKEN_QUERY=0x0008
_TOKEN_USER=1
_SE_FILE_OBJECT=1
_SDDL_REVISION_1=1
_ACL_SIZE_INFORMATION_CLASS=2

if os.name=='nt':
    class _SID_AND_ATTRIBUTES(ct.Structure):
        _fields_=[('Sid',ct.c_void_p),('Attributes',w.DWORD)]

    class _TOKEN_USER_STRUCT(ct.Structure):
        _fields_=[('User',_SID_AND_ATTRIBUTES)]

    class _ACL_SIZE_INFORMATION(ct.Structure):
        _fields_=[('AceCount',w.DWORD),('AclBytesInUse',w.DWORD),('AclBytesFree',w.DWORD)]

    _advapi32=ct.WinDLL('advapi32',use_last_error=True)
    _kernel32=ct.WinDLL('kernel32',use_last_error=True)
    _advapi32.OpenProcessToken.argtypes=[w.HANDLE,w.DWORD,ct.POINTER(w.HANDLE)]
    _advapi32.OpenProcessToken.restype=w.BOOL
    _advapi32.GetTokenInformation.argtypes=[w.HANDLE,ct.c_int,ct.c_void_p,w.DWORD,ct.POINTER(w.DWORD)]
    _advapi32.GetTokenInformation.restype=w.BOOL
    _advapi32.ConvertSidToStringSidW.argtypes=[ct.c_void_p,ct.POINTER(w.LPWSTR)]
    _advapi32.ConvertSidToStringSidW.restype=w.BOOL
    _advapi32.IsValidSid.argtypes=[ct.c_void_p]
    _advapi32.IsValidSid.restype=w.BOOL
    _advapi32.GetLengthSid.argtypes=[ct.c_void_p]
    _advapi32.GetLengthSid.restype=w.DWORD
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes=[
        w.LPCWSTR,w.DWORD,ct.POINTER(ct.c_void_p),ct.POINTER(w.ULONG)]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype=w.BOOL
    _advapi32.GetSecurityDescriptorDacl.argtypes=[
        ct.c_void_p,ct.POINTER(w.BOOL),ct.POINTER(ct.c_void_p),ct.POINTER(w.BOOL)]
    _advapi32.GetSecurityDescriptorDacl.restype=w.BOOL
    _advapi32.SetNamedSecurityInfoW.argtypes=[
        w.LPWSTR,ct.c_int,w.DWORD,ct.c_void_p,ct.c_void_p,ct.c_void_p,ct.c_void_p]
    _advapi32.SetNamedSecurityInfoW.restype=w.DWORD
    _advapi32.GetNamedSecurityInfoW.argtypes=[
        w.LPWSTR,ct.c_int,w.DWORD,ct.c_void_p,ct.c_void_p,
        ct.POINTER(ct.c_void_p),ct.c_void_p,ct.POINTER(ct.c_void_p)]
    _advapi32.GetNamedSecurityInfoW.restype=w.DWORD
    _advapi32.GetSecurityDescriptorControl.argtypes=[
        ct.c_void_p,ct.POINTER(w.WORD),ct.POINTER(w.DWORD)]
    _advapi32.GetSecurityDescriptorControl.restype=w.BOOL
    _advapi32.IsValidAcl.argtypes=[ct.c_void_p]
    _advapi32.IsValidAcl.restype=w.BOOL
    _advapi32.GetAclInformation.argtypes=[ct.c_void_p,ct.c_void_p,w.DWORD,ct.c_int]
    _advapi32.GetAclInformation.restype=w.BOOL
    _advapi32.GetAce.argtypes=[ct.c_void_p,w.DWORD,ct.POINTER(ct.c_void_p)]
    _advapi32.GetAce.restype=w.BOOL
    _advapi32.EqualSid.argtypes=[ct.c_void_p,ct.c_void_p]
    _advapi32.EqualSid.restype=w.BOOL
    _kernel32.GetCurrentProcess.argtypes=[]
    _kernel32.GetCurrentProcess.restype=w.HANDLE
    _kernel32.CloseHandle.argtypes=[w.HANDLE]
    _kernel32.CloseHandle.restype=w.BOOL
    _kernel32.LocalFree.argtypes=[ct.c_void_p]
    _kernel32.LocalFree.restype=ct.c_void_p

def _is_link(path):
    if path.is_symlink():return True
    is_junction=getattr(path,'is_junction',None)
    return bool(is_junction and is_junction())

def _current_user_sid():
    token=w.HANDLE()
    if not _advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(),_TOKEN_QUERY,ct.byref(token)):
        raise OSError('Could not open the current Windows account token: '+str(ct.WinError(ct.get_last_error())))
    try:
        needed=w.DWORD()
        _advapi32.GetTokenInformation(token,_TOKEN_USER,None,0,ct.byref(needed))
        if needed.value<ct.sizeof(_TOKEN_USER_STRUCT):raise OSError('Could not read the current Windows account SID.')
        buffer=ct.create_string_buffer(needed.value)
        if not _advapi32.GetTokenInformation(token,_TOKEN_USER,buffer,needed,ct.byref(needed)):
            raise OSError('Could not read the current Windows account SID: '+str(ct.WinError(ct.get_last_error())))
        sid=ct.cast(buffer,ct.POINTER(_TOKEN_USER_STRUCT)).contents.User.Sid
        if not sid or not _advapi32.IsValidSid(sid):raise OSError('Current Windows account SID is invalid.')
        sid_length=_advapi32.GetLengthSid(sid)
        if not sid_length:raise OSError('Current Windows account SID is empty.')
        raw=ct.string_at(sid,sid_length)
        text=w.LPWSTR()
        if not _advapi32.ConvertSidToStringSidW(sid,ct.byref(text)):
            raise OSError('Could not format the current Windows account SID: '+str(ct.WinError(ct.get_last_error())))
        try:sid_text=text.value
        finally:_kernel32.LocalFree(ct.cast(text,ct.c_void_p))
        if not re.fullmatch(r'S-\d+(?:-\d+)+',sid_text or ''):raise OSError('Current Windows account SID is invalid.')
        return sid_text,raw
    finally:_kernel32.CloseHandle(token)

def _verify_private_dacl(path,sid_raw,is_dir):
    descriptor=ct.c_void_p()
    dacl=ct.c_void_p()
    error=_advapi32.GetNamedSecurityInfoW(str(path),_SE_FILE_OBJECT,_DACL_SECURITY_INFORMATION,
                                          None,None,ct.byref(dacl),None,ct.byref(descriptor))
    if error:raise OSError('Could not verify permissions on '+str(path)+': '+str(ct.WinError(error)))
    try:
        if not descriptor.value or not dacl.value:raise RuntimeError('Private permissions are missing on '+str(path)+'.')
        control=w.WORD(); revision=w.DWORD()
        if not _advapi32.GetSecurityDescriptorControl(descriptor,ct.byref(control),ct.byref(revision)):
            raise OSError('Could not verify permissions on '+str(path)+': '+str(ct.WinError(ct.get_last_error())))
        if not control.value&_SE_DACL_PROTECTED or not control.value&_SE_DACL_PRESENT:
            raise RuntimeError('Permissions are not protected on '+str(path)+'.')
        if not _advapi32.IsValidAcl(dacl):raise RuntimeError('Private permissions are invalid on '+str(path)+'.')
        info=_ACL_SIZE_INFORMATION()
        if not _advapi32.GetAclInformation(dacl,ct.byref(info),ct.sizeof(info),_ACL_SIZE_INFORMATION_CLASS):
            raise OSError('Could not verify permissions on '+str(path)+': '+str(ct.WinError(ct.get_last_error())))
        if info.AceCount!=1:raise RuntimeError('Permissions contain extra entries on '+str(path)+'.')
        ace=ct.c_void_p()
        if not _advapi32.GetAce(dacl,0,ct.byref(ace)):
            raise OSError('Could not verify permissions on '+str(path)+': '+str(ct.WinError(ct.get_last_error())))
        header=ct.string_at(ace.value,8)
        ace_type,ace_flags=header[0],header[1]
        ace_size=int.from_bytes(header[2:4],'little')
        mask=int.from_bytes(header[4:8],'little')
        if ace_type!=0 or ace_flags!=(3 if is_dir else 0) or mask!=_FILE_ALL_ACCESS or ace_size<8+len(sid_raw):
            raise RuntimeError('Unexpected permissions on '+str(path)+'.')
        sid_pointer=ct.c_void_p(ace.value+8)
        sid_expected=(ct.c_ubyte*len(sid_raw)).from_buffer_copy(sid_raw)
        if ct.string_at(sid_pointer,len(sid_raw))!=sid_raw or not _advapi32.EqualSid(
                sid_pointer,ct.cast(sid_expected,ct.c_void_p)):
            raise RuntimeError('Permissions are not limited to the current Windows account on '+str(path)+'.')
    finally:_kernel32.LocalFree(descriptor)

def _apply_private_dacl(path,sid_text,sid_raw,is_dir):
    path=str(path)
    inherited='OICI' if is_dir else ''
    sddl=f'D:P(A;{inherited};FA;;;{sid_text})'
    descriptor=ct.c_void_p()
    if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl,_SDDL_REVISION_1,ct.byref(descriptor),None):
        raise OSError('Could not build private permissions: '+str(ct.WinError(ct.get_last_error())))
    try:
        present=w.BOOL(); dacl=ct.c_void_p(); defaulted=w.BOOL()
        if not _advapi32.GetSecurityDescriptorDacl(descriptor,ct.byref(present),ct.byref(dacl),ct.byref(defaulted)):
            raise OSError('Could not build private permissions: '+str(ct.WinError(ct.get_last_error())))
        if not present.value or not dacl.value:raise OSError('Could not build private permissions for '+path+'.')
        error=_advapi32.SetNamedSecurityInfoW(
            path,_SE_FILE_OBJECT,_DACL_SECURITY_INFORMATION|_PROTECTED_DACL_SECURITY_INFORMATION,
            None,None,dacl,None)
        if error:raise OSError('Could not restrict access to '+path+': '+str(ct.WinError(error)))
    finally:_kernel32.LocalFree(descriptor)
    _verify_private_dacl(path,sid_raw,is_dir)

def _harden_tree(path,sid_text,sid_raw):
    if _is_link(path):raise OSError('Unexpected link in the private settings folder: '+str(path))
    if path.is_dir():
        _apply_private_dacl(path,sid_text,sid_raw,True)
        for child in path.iterdir():
            if _is_link(child):raise OSError('Unexpected link in the private settings folder: '+str(child))
            if child.is_dir():_harden_tree(child,sid_text,sid_raw)
            elif child.is_file():_apply_private_dacl(child,sid_text,sid_raw,False)
            else:raise OSError('Unexpected item in the private settings folder: '+str(child))
    elif path.is_file():_apply_private_dacl(path,sid_text,sid_raw,False)
    else:raise OSError('Unexpected item in the private settings folder: '+str(path))

def restrict_folder(folder):
    folder=Path(folder)
    if _is_link(folder):raise OSError('Settings folder must not be a link: '+str(folder))
    if not folder.is_dir():raise OSError('Settings folder does not exist: '+str(folder))
    if os.name!='nt':
        os.chmod(folder,0o700)
        return
    sid_text,sid_raw=_current_user_sid()
    _harden_tree(folder,sid_text,sid_raw)

def server_disabled(row):
    return isinstance(row,list) and len(row)>5 and row[5] is True

def _valid_servers(data):
    if not isinstance(data,dict):return False
    for name,row in data.items():
        if not isinstance(name,str) or not name:return False
        if not isinstance(row,list) or len(row) not in (3,4,5,6):return False
        host,port,pin=row[:3]
        if not isinstance(host,str) or not host:return False
        if type(port) is not int or not 1<=port<=65535:return False
        if not isinstance(pin,str):return False
        if any(not isinstance(item,str) for item in row[3:5]):return False
        if len(row)==6 and row[5] is not True:return False
    return True

def _encrypted_servers(servers):
    plain=json.dumps(servers,indent=2).encode('utf-8')
    blob=protect(plain)
    if protect(blob,True)!=plain:raise RuntimeError('Encrypted server list failed verification.')
    return plain,blob

def restrict_file(path):
    path=Path(path)
    if _is_link(path):raise OSError('Unexpected link in the private settings folder: '+str(path))
    if not path.is_file():raise OSError('Unexpected file in the private settings folder: '+str(path))
    if os.name!='nt':
        os.chmod(path,0o600)
        return
    sid_text,sid_raw=_current_user_sid()
    _apply_private_dacl(path,sid_text,sid_raw,False)

def _write_verified_temp(config,plain,blob):
    temp=config.with_name(f'{config.stem}.{secrets.token_hex(8)}.tmp')
    try:
        with open(temp,'wb') as handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        restrict_file(temp)
        if protect(temp.read_bytes(),True)!=plain:
            raise RuntimeError('Encrypted server list failed verification.')
        return temp
    except Exception:
        with contextlib.suppress(OSError):temp.unlink()
        raise

def _replace_file(source,target):
    for attempt in range(3):
        try:
            os.replace(source,target)
            return
        except PermissionError:
            if attempt==2:raise
            time.sleep(0.05*(attempt+1))

def _publish_initial(config,servers):
    plain,blob=_encrypted_servers(servers)
    temp=_write_verified_temp(config,plain,blob)
    try:
        try:
            if os.name=='nt':os.rename(temp,config)
            else:os.link(temp,config)
        except FileExistsError as exc:
            raise RuntimeError('An encrypted server list appeared during migration. Restart to verify both files.') from exc
        try:verified=json.loads(protect(config.read_bytes(),True))
        except Exception as exc:
            raise RuntimeError('Encrypted server list failed migration verification.') from exc
        if verified!=servers:raise RuntimeError('Encrypted server list failed migration verification.')
    finally:
        with contextlib.suppress(OSError):temp.unlink()

def save_servers(config,servers):
    config=Path(config)
    if not _valid_servers(servers):raise RuntimeError('Unexpected server list format.')
    plain,blob=_encrypted_servers(servers)
    temp=_write_verified_temp(config,plain,blob)
    try:_replace_file(temp,config)
    finally:
        with contextlib.suppress(OSError):temp.unlink()

def _remove_plain(path,label):
    try:path.unlink()
    except OSError as exc:raise RuntimeError('Could not remove '+label+' at '+str(path)+'.') from exc

def _cleanup_stale_temp(legacy):
    stale=legacy.with_name('servers.tmp')
    if stale.exists():_remove_plain(stale,'old temporary server list')

def load_servers(config,legacy):
    config,legacy=Path(config),Path(legacy)
    if config.exists() and not config.is_file():
        raise RuntimeError('Encrypted server list path is not a file: '+str(config)+'.')
    if config.is_file():
        try:data=json.loads(protect(config.read_bytes(),True))
        except Exception as exc:raise RuntimeError('Could not read encrypted server list at '+str(config)+'.') from exc
        if not _valid_servers(data):raise RuntimeError('Unexpected server list format in '+str(config)+'.')
        if legacy.exists():
            if not legacy.is_file():raise RuntimeError('Old plain-text server list path is not a file: '+str(legacy)+'.')
            try:old=json.loads(legacy.read_text(encoding='utf-8'))
            except Exception as exc:raise RuntimeError('Old plain-text server list at '+str(legacy)+' has different contents.') from exc
            if old!=data:raise RuntimeError('Old plain-text server list at '+str(legacy)+' has different contents.')
            _remove_plain(legacy,'old plain-text server list')
        _cleanup_stale_temp(legacy)
        return data
    if legacy.exists() and not legacy.is_file():
        raise RuntimeError('Old plain-text server list path is not a file: '+str(legacy)+'.')
    if not legacy.is_file():
        _cleanup_stale_temp(legacy)
        return {}
    try:data=json.loads(legacy.read_text(encoding='utf-8'))
    except Exception as exc:raise RuntimeError('Could not read server list at '+str(legacy)+'.') from exc
    if not _valid_servers(data):raise RuntimeError('Unexpected server list format in '+str(legacy)+'.')
    _publish_initial(config,data)
    _remove_plain(legacy,'old plain-text server list')
    _cleanup_stale_temp(legacy)
    return data
