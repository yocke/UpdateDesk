# UpdateDesk

UpdateDesk checks and installs updates on Debian and Ubuntu servers from a Windows PC. Each server gets one limited login. The private key stays on your PC.

![UpdateDesk 1.1.6](screenshot.png)

## Install

There are two ways to run UpdateDesk. The exe is the usual way.

### 1. The exe, the usual way

**Windows will warn you.** `UpdateDesk.exe` is not signed. A signed file would show a publisher name. This file does not, so Windows says it does not recognize the app. That warning is expected.

**Always check the hash against `manifest.txt` before you install.** Do this every time you download the program, before you open it.

1. Download [UpdateDesk.exe](https://github.com/yocke/UpdateDesk/releases/latest) from the latest release. If the browser asks, choose Keep.
2. Download `manifest.txt` from that same release. In PowerShell, run `Get-FileHash UpdateDesk.exe`. Do not open the program until the Hash matches the SHA256 line in `manifest.txt`. That file is signed with the project's release key. The updater checks the same file before it installs an update. This is not the Windows publisher signature, so the warning above still appears.
3. Open the downloaded file.
4. When Windows says it protected your PC, choose **More info**, then **Run anyway**.
5. The first time, UpdateDesk copies itself into your local AppData folder and adds a Desktop shortcut and a Start menu shortcut. The window then opens.
6. After that, start UpdateDesk from the Desktop shortcut or the Start menu.

Close UpdateDesk before you replace the program, or the copy cannot finish.

Python is inside the program. This way does not need a separate Python or OpenSSH setup.

### 2. Run from the folder

This way does not install UpdateDesk. No shortcut is added. You keep the unzipped folder and start it from there.

It still needs two things that are already on a PC set up for this project: Python 3.14, 64-bit, in `C:\Python314`, and Windows OpenSSH. If those are missing, use the exe instead.

1. Download [Source code (zip)](https://github.com/yocke/UpdateDesk/archive/refs/tags/v1.1.6.zip) and unzip the whole folder. Leave the files together.
2. Double-click `UpdateDesk.pyw`. No command window opens.
3. Next time, double-click `UpdateDesk.pyw` in that same folder.

Rest the pointer on a button. A small note explains what that button does. The note stays beside that button when the window is on another screen.

Appearance switches the window between black and white. The saved server list stays hidden until the update-key passphrase is accepted.

Remove helper removes the helper scripts, the aptcheck user, and `/var/lib/aptcheck` from the selected server. It uses that server's administrator account. A setup that is not this helper is left in place.

Remove program deletes UpdateDesk from this PC. It asks whether to keep or remove the helpers on the saved servers. The saved list and update key on this PC are deleted only if you say yes.

## Add a server

Click **Add server** and enter the administrator as `admin@host` or `admin@host:2222`. The usual SSH port is 22.

The first connection saves the server key. You do not type a fingerprint. A later connection stops if that key has changed. A key marked revoked in the Windows known hosts file is still refused.

## Move to another PC

Use this when you change computers or reinstall Windows.

**Save backup** asks for the update-key passphrase and writes one file. Keep that file and the passphrase together, somewhere you can copy, such as a USB stick. Save it outside the UpdateDesk settings folder. Passwords are not in the backup.

**Restore backup** on the new PC asks for the same passphrase. If that PC already has an UpdateDesk key or server list, it asks before it replaces them.

Copying the settings folder by itself does not work on another PC. The server list is locked to the Windows account that saved it.

## Updates

**Open the program again.** Version 1.1.3 or later should already be installed. If a box said it failed to load the Python DLL, that was the first start after the update.

A release can include one short urgent note. The line `Urgent:` starts it, and a blank line ends it. UpdateDesk shows that note when it checks GitHub.

UpdateDesk checks GitHub when it starts. When a newer release is there, it asks before it downloads. A bar shows how much of the file has arrived. The program then shuts down fully and opens again, even if a check is still running. The helper that swaps in the new program stays running after the old window closes. Hold Shift and click to select several servers. Ctrl-click adds or removes one. Ctrl+A selects every server. Disable leaves the selected servers in the list and out of checks, installs, cleanup, reboot, and setup on all. Check selected, Install updates, Preview cleanup and Forget use that whole selection. Edit, Set up selected and Reboot still use one server. If the passphrase window is open, UpdateDesk closes that window and continues the update. The Programs column says Up to date, or names a program that has a package update. Open a server to see each program and whether it is up to date. Run Update setup on all once so the helper matches. Click a server and its details open under that row, on the Programs, Updates, All installed, and Kernels tabs. You type the update-key passphrase once each time the program opens. Checks, installs, cleanup, reboot, and setup reuse it until you close the program. The passphrase is asked again the next time the program opens. That window asks for the update key and does not show a folder path.

If the new window does not open, close UpdateDesk and start the Desktop shortcut. If a box says it failed to load the Python DLL, the new program is already installed. Open the Desktop shortcut. A downloaded copy that did not finish is in the local AppData UpdateDesk folder, named `UpdateDesk.new.exe`.

Set up selected and Update setup on all ask for the administrator password once. That password is also used for sudo when the helper on the server must be updated. It stays only for that setup.

## Version

The window title shows the version. This copy is 1.1.6. When the program changes, change `VERSION` at the top of `desk.py`, then tag that same number on GitHub.

Longer notes are in [README.txt](README.txt).

## License

UpdateDesk's own program is under the MIT license. The text is in [LICENSE](LICENSE).

The libraries and the small tools inside the program keep their own licenses. [NOTICES.txt](NOTICES.txt) names each one and points at its license text.
