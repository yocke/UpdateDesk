UpdateDesk
==========

Version 1.1.6. The window title shows the same number. Change VERSION at the
top of desk.py when the program changes, then tag that number on GitHub.
Open the program again. Version 1.1.3 or later should already be installed.
If a box said it failed to load the Python DLL, that was the first start
after the update.
A release can include one short urgent note. The line Urgent: starts it,
and a blank line ends it. UpdateDesk shows that note when it checks GitHub.
On startup, UpdateDesk checks GitHub for a newer release and offers to
download and install it. A bar shows how much of the download has arrived.
If the passphrase window is open, UpdateDesk closes it and continues the
update. The passphrase is asked again the next time the program opens.
That window asks for the update key and does not show a folder path.
A public repository needs no token. If GitHub hides the releases, UpdateDesk
asks for a token that can read the repository, saves it encrypted on this PC,
and leaves it out of backups. The installed program shuts down fully and
opens again after an install, even if a check is still running. The helper
that swaps in the new program stays running after the old window closes. If it does
not open, close UpdateDesk and start the Desktop
shortcut. If a box says it failed to load the Python DLL, the new program
is already installed. Open the Desktop shortcut. A copy that did not finish is UpdateDesk.new.exe in
%LOCALAPPDATA%\UpdateDesk. The editable .py copy only reports the new release.

Install
-------
There are two ways to run UpdateDesk. The exe is the usual way.

Way 1. The exe, the usual way
UpdateDesk.exe is not signed. Windows will warn you the first time you open
it. A signed file would show a publisher name. This file does not, so Windows
says it does not recognize the app. That warning is expected.

Always check the hash against manifest.txt before you install. Do this
every time you download the program, before you open it.

1. Download UpdateDesk.exe from the latest GitHub release. If the browser
   asks, choose Keep.
2. Download manifest.txt from that same release. In PowerShell, run
   Get-FileHash UpdateDesk.exe. Do not open the program until the Hash
   matches the SHA256 line in manifest.txt. That file is signed with the
   project's release key. The updater checks the same file before it
   installs an update. This is not the Windows publisher signature, so
   the warning above still appears.
3. Open the file.
4. When Windows says it protected your PC, choose More info, then Run anyway.
5. The first time, UpdateDesk copies itself to %LOCALAPPDATA%\UpdateDesk
   and adds a Desktop shortcut and a Start menu shortcut. The window opens.
6. After that, start UpdateDesk from the Desktop shortcut or the Start menu.

Python is inside that program, and so is the small OpenSSH tool the program
uses to read known_hosts. This way does not need a separate Python or OpenSSH
setup.

Way 2. Run from the folder
This way does not install UpdateDesk. No shortcut is added. You keep the
unzipped folder and start it from there. It still needs Python 3.14, 64-bit,
in C:\Python314, and Windows OpenSSH at
%SystemRoot%\System32\OpenSSH\ssh-keygen.exe. If those are missing, use the
exe instead.

1. Download the source zip from the same GitHub release and unzip the whole
   folder. Leave the files together, including vendor, local_vault.py and
   local_store.py.
2. Double-click UpdateDesk.pyw. It opens with no command window, using
   C:\Python314\pythonw.exe -I.
3. Next time, double-click UpdateDesk.pyw in that same folder.

Appearance switches the window between black and white and remembers the choice.
The saved server list stays hidden until the update-key passphrase is accepted.
Remove helper removes the helper scripts, the aptcheck user, and the folder
/var/lib/aptcheck from the one selected server. UpdateDesk uses that server
administrator account. Older aptcheck helpers are included. A setup that is
not the aptcheck helper is left in place.
Remove program deletes the installed copy and both shortcuts, then closes.
It asks whether to keep or remove the helper, the aptcheck user, and
/var/lib/aptcheck on the saved servers. The saved server list and update
key on this PC are deleted only after you say yes.
Rest the pointer on a button to read what it does. That note stays
beside the button when the window is on another screen.
The folder of .py files is for the second way above, and for editing.

Getting started
---------------
Saved settings and keys stay in %USERPROFILE%\.ssh\updatedesk. UpdateDesk sets
and verifies a protected folder ACL that allows only your Windows account. If
it cannot secure the folder or its files, it reports the error and does not
load saved servers or keys. Repair permissions on that folder, keep it private
and do not share it or replace it with a link, then restart.
The server list is encrypted with Windows DPAPI in servers.dpapi. An older
plain-text servers.json is migrated on first launch and removed only after the
encrypted copy is verified. If both files exist with different contents, or the
encrypted file cannot be read, both are preserved and an error is shown.
Upgrading the desktop app does not require setting up servers again. DPAPI
files cannot be decrypted after copying them to another PC or Windows account.
Use Save backup and Restore backup to move the update key and the server list.
The backup file is locked with the update-key passphrase. Keep that file and
the passphrase. Restore asks for the passphrase, then builds a new Windows
lock for the server list on that PC. If this PC already has a key or server
list, Restore asks before it replaces them. Save the backup outside the
settings folder. Passwords are not in the backup because they are never saved.

Use Add server and enter admin@host or admin@host:2222. The default SSH
port is 22. Edit changes the alias, address, administrator or host key.
Click Name or IP / Host to change the sort order.

Use standard Debian or Ubuntu with Python 3.10+, APT, sudo, OpenSSH and SFTP.
Adding a server saves the key it presents. You do not type a fingerprint.
A later connection stops if that key has changed.
Keys marked @revoked in %USERPROFILE%\.ssh\known_hosts are rejected before
authentication, even when a saved server pin matches that revoked key.

UpdateDesk checks the restricted login first. It compares both reported
helper SHA-256 hashes with install.py. Current installations skip admin login.
For older or missing installations it asks for that administrator's SSH
password directly. Saved SSH keys and the SSH agent are not used. Custom SSH configuration, jump
hosts, interactive MFA and sudo requiring a terminal are unsupported.

Use Set up selected for one server or Update setup on all for a batch.
Each row has its own admin username. Blank rows are skipped. Usernames are
saved in the encrypted server list. Set up selected and Update setup on all
ask for the administrator password once. That password is used for SSH and,
when the helper must be updated, for sudo. It is not saved. If sudo rejects
it, UpdateDesk asks again. A wrong password can be typed again, up to three
times, on that server. Cancel stops without using another try. Reboot still
asks for its own sudo password.
The app uploads install.py and identity.pub into a private temporary directory,
runs the installer via sudo and attempts to remove the uploads on exit.
It backs up changed managed scripts under /var/lib/aptcheck before replacement.
A rejected key on an existing account, unrelated account or custom permissions
require manual review. Repeat setup after resolving the reported issue.

The local identity private key allows package checks, upgrades, cleanup and
inventory on every enrolled server. Only the public key is uploaded. UpdateDesk
protects the private key with an OpenSSH passphrase. Use at least 8 non-space
characters and keep it in a password manager: it cannot be recovered if
forgotten, and re-enrolling servers with a new key would be required.

On first use after upgrading, an older unencrypted identity key is re-encrypted
in place with the passphrase you choose. Its key material and identity.pub do
not change, so existing server enrolments keep working. If migration or
creation fails, or you cancel it, UpdateDesk does not use the unprotected key.
You type the update-key passphrase once when the program opens. UpdateDesk
keeps that unlock until you close the program. Checks, server details, install
updates, preview cleanup, reboot, and server setup reuse it and do not ask
again. Save backup and Restore backup still ask, because those lock or open a
file with the passphrase. The administrator password for a server is separate
and is still asked when you set up or reboot that server. Passwords and
passphrases are entered in masked fields and are never saved. New keys are
created passphrase-protected.
With saved servers, the automatic startup check asks for the passphrase first
(or offers to protect an older unencrypted key). Cancel on that opening
passphrase closes the program. A wrong passphrase can be tried again.
The same update key can still run checks and changes if someone uses it
outside UpdateDesk.

If the key is lost or was ever exposed, a server administrator must remove
the old aptcheck installation from the affected servers before setting them
up again with a new key. Reboots use the separate administrator login.

Checking servers
----------------
Startup, Check all, and Check selected run up to ten servers at the same time. Any further server starts when one of those finishes. A check refreshes
APT lists, simulates upgrade and cleanup, and verifies helper hashes. It never
installs packages, removes files, updates helpers or requests admin credentials.
Check selected refreshes the selected servers. Hold Shift and click to select several. Ctrl-click adds or removes one. Ctrl+A selects every server. Disable leaves selected servers in the list and out of checks, installs, cleanup, reboot, and setup on all. Edit, setup and reboot still use one server. Normal server output
(stdout and stderr combined) is limited to 16,000,000 bytes per operation to
protect this PC from a malfunctioning server. Exceeding the limit fails the
operation with an error instead of truncating it and reporting success.

Green means current or successful, amber indicates available updates or cleanup,
purple means reboot required, red indicates an error, blue indicates activity
and gray indicates an unchecked or uncertain result. An older helper may show
only an SSH build hint. Use setup to enable missing reporting features.

OS arrows show published versions, not direct upgrade eligibility or security
support. Ubuntu LTS servers compare only against LTS releases. The list and
details share a one-hour cache. Failed lookups retry on a subsequent check
after a minute. The PC requests only the relevant public URL

    https://changelogs.ubuntu.com/meta-release
    https://deb.debian.org/debian/dists/stable/Release

The Programs column says Up to date, or names a program whose package has a newer version. Open a server to see each program and whether it is up to date. PHP, Snap, and the extra UniFi service names are left out. A program with no install package is left out, because the check cannot tell if it is current. Container image updates are not checked. UniFi OS on its own console is not seen by this scan. Programs says Update helper when the server helper is too old. Run Update setup on all once, then check again.
Click a server to open those lists under that row, on separate tabs.
Candidates use the last refreshed APT lists and can include held or phased
packages. The running kernel comes from uname. A backup image is the target of
/vmlinuz.old or /boot/vmlinuz.old if present. This cannot guarantee bootability.
A Proxmox LXC is labeled in the details. It uses the host kernel and has no kernel package of its own.

Maintenance
-----------
Install updates acts on the selected server after confirmation. APT refreshes
again, so versions can change. Back up first and use a maintenance window.
Services can restart. Modified configuration files are kept on dpkg conflicts.
A new kernel is installed only when every new package belongs to the kernel.
Any other new package stays held back, and so does a kernel that would remove
a package. This app never performs a distribution upgrade. Review reboot
notices and service restarts. A check fills in the OS and the update count
while the server is still scanning. An empty download cache is not scanned
again. After this program is updated, run Update setup on all once so each
server receives the new helper.

Preview cleanup lists unused dependencies and obsolete downloads. Estimates
use dpkg Installed-Size and APT download sizes. Actual results vary. Check
kernel packages and dependencies of manually installed software. Keep a working
fallback kernel. Confirm within five minutes to run the applicable autoremove
and autoclean steps. Changed plans cancel removal. No forced kernel purge.

Reboot interrupts services. Confirm the selected host and administrator, who
must be allowed to run sudo /usr/bin/systemctl reboot. Keep the app open.
Monitoring waits up to ten minutes, verifies a new boot ID when available,
then checks for updates. Older helpers require an observed SSH outage followed
by a successful login. No automatic reboot retry occurs. Stop waiting affects
only the selected monitor and cannot cancel the restart. Other servers remain
available. Batch operations skip restarting servers.

Removing access
---------------
Forget removes only the local entry. To disable new key logins on the server

    sudo mv /var/lib/aptcheck/.ssh/authorized_keys /var/lib/aptcheck/.ssh/disabled

Wait for existing operations to finish. To uninstall, first verify the
aptcheck user and these paths belong to UpdateDesk. /var/lib/aptcheck must
be a real directory on that server, not a link. Then run

    sudo rm /etc/sudoers.d/aptcheck
    sudo userdel aptcheck
    sudo rm /usr/local/sbin/aptcheck-shell /usr/local/sbin/aptcheck-run
    sudo find /var/lib/aptcheck -xdev -depth -delete
    sudo groupdel aptcheck
    sudo rm -f /var/mail/aptcheck /var/spool/mail/aptcheck

groupdel can say the group is already gone. That is fine.

License
-------
UpdateDesk's own program is under the MIT license. The text is in the LICENSE
file. The libraries and the small tools inside the program keep their own
licenses. NOTICES.txt names each one and points at its license text.
