"""Windows DPAPI encryption for UpdateDesk's local settings."""
import ctypes as c
from ctypes import wintypes as w

class Blob(c.Structure):
    _fields_=[('size',w.DWORD),('data',c.c_void_p)]

def protect(data,decode=False):
    data=bytes(data)
    buf=c.create_string_buffer(data)
    source=Blob(len(data),c.addressof(buf))
    result=Blob()
    api=c.WinDLL('crypt32',use_last_error=True)
    fn=api.CryptUnprotectData if decode else api.CryptProtectData
    if not fn(c.byref(source),None,None,None,None,1,c.byref(result)):
        raise c.WinError(c.get_last_error())
    try:return c.string_at(result.data,result.size)
    finally:c.WinDLL('kernel32',use_last_error=True).LocalFree(c.c_void_p(result.data))
