# nfsd - NFSv3 server for Windows (PXE live boot, optional write access)

A small native C++17 NFS server with a Qt 6 GUI. It exists for one job: let PXE clients
boot an extracted Ubuntu ISO live (`boot=casper netboot=nfs`) without downloading the whole ISO.

* NFSv3 + MOUNT v3 + portmapper v2, TCP and UDP
* **Read-only by default**; an export can be switched to read-write (create, write, truncate, mkdir, rename, remove, rmdir, commit). On a read-only export every change returns `NFS3ERR_ROFS`.
* **Symlinks** are supported (`ln -s`, `readlink`, rename, remove) on writable exports. Hard links and device nodes are not (`NFS3ERR_NOTSUPP`).
* Per-export allow list (IPv4 / CIDR)
* The server never follows a symlink; it only returns the link text and the client resolves it itself, so a link cannot lead out of the shared folder. Windows junctions are hidden.
* Sub-folder mounts work (`/ubuntu/casper`)

## Using it

1. Extract the ISO with 7-Zip into e.g. `C:\pxe\ubuntu`.
2. Run `nfsd_gui.exe`, **Add...** the folder, name it `/ubuntu`, restrict **Allowed hosts** to your LAN (e.g. `192.168.1.0/24`).
3. Click **Allow in Windows Firewall** (needs Administrator, once) and **Start server**.
4. Kernel command line of the PXE entry:

   ```
   boot=casper netboot=nfs nfsroot=192.168.1.10:/ubuntu ip=dhcp persistent ---
   ```

`nfsd_cli.exe --export /ubuntu=C:\pxe\ubuntu,allowed=192.168.1.0/24` runs the same server without a GUI.
Add `,rw` for a writable export, e.g. `--export /data=D:\share,rw,allowed=192.168.1.0/24`.

### Writing

Tick **Allow writing** in the folder dialog (or use `,rw`). There is no user login or uid mapping: every client
acts as the Windows account that runs the server, and files appear as mode 0777. **Always set Allowed hosts** on a
writable export. Do not make the live-boot export writable; use a separate export for data.
`WRITE` with `stable != UNSTABLE` and `COMMIT` flush to disk (`fsync`/`_commit`).

Ports: NFS/MOUNT 2049 and portmapper 111 (TCP+UDP). Stop the Windows "Client for NFS" feature
if it already uses those ports.

## Known limits

* IPv4 only. No authentication beyond the IP allow list - use it on a trusted LAN only. File ownership and permissions are not mapped (Windows ACLs are not used).
* Symlinks made by NFS clients are stored on the Windows disk as small marker files
  (`!<nfsd-symlink>` + target text) so no Administrator / Developer Mode is needed. In Windows Explorer they look like
  tiny files; copying the folder with Windows tools copies the markers, not real links. Real NTFS symlinks that
  already exist in the folder (e.g. extracted by 7-Zip as Administrator) are shown to clients as symlinks too.
* A typical 7-Zip extraction of a live ISO has no symlinks at all; Ubuntu live ISOs boot without them.
* Symlink targets are limited to 4096 bytes; Windows-style absolute targets (`C:\...`) mean nothing to Linux clients.
* NFS file handles are not persistent across a server restart; clients need to remount. Handles do follow a file when it is renamed.
* No file locking (NLM); mount with `nolock`. Do not run two writers on the same file.
* Tested: Linux (ASan/UBSan, own RPC client + libnfs). The Windows build is compiled and
  protocol-tested by CI; a real PXE boot on your hardware still has to be verified by you.

## Build

```
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release
```

GitHub Actions builds on every push; pushing a tag like `v0.1.0` publishes `nfsd-windows-x64.zip`
as a release.
