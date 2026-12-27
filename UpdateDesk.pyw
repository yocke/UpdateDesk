from pathlib import Path
import subprocess
import sys

PYTHONW = Path(r'C:\Python314\pythonw.exe')

def _message(text):
    import ctypes
    ctypes.windll.user32.MessageBoxW(None, text, 'UpdateDesk', 0x10)

def main():
    here = Path(__file__).resolve()
    # A .pyw opens with no command window. Restart with the pinned Python when
    # Windows used a different one or did not pass the isolated flag.
    if not PYTHONW.is_file():
        _message('UpdateDesk needs Python 3.14 at ' + str(PYTHONW) + '.\nInstall Python 3.14 x64 or edit PYTHONW in UpdateDesk.pyw.')
        return 1
    if Path(sys.executable).resolve() != PYTHONW.resolve() or not sys.flags.isolated:
        subprocess.Popen([str(PYTHONW), '-I', str(here)], cwd=str(here.parent), close_fds=True)
        return 0
    try:
        import runpy
        runpy.run_path(str(here.with_name('desk.py')), run_name='__main__')
    except Exception as error:
        import tkinter.messagebox as messagebox
        messagebox.showerror('UpdateDesk could not start', str(error))
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
