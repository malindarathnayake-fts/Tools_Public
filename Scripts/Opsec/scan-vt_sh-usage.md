# scan-vt.sh

Static triage of untrusted Windows binaries from WSL/Linux. It hashes files, checks for embedded signatures, extracts URLs and IPs, and looks files up on VirusTotal. It never executes the binaries.

## Setup (once)

In PowerShell:

```powershell
wsl --install -d Ubuntu-24.04
```

In Ubuntu:

```bash
sudo apt update && sudo apt install -y curl jq file binutils 7zip osslsigncode
cp /mnt/c/Coding_Workspace/pentest/scan-vt.sh ~/ && chmod +x ~/scan-vt.sh
mkdir -p ~/vendor && cp -r /mnt/d/vendor/. ~/vendor/    # change to your folder
```

### Optional: lock down WSL

By default, WSL can launch Windows EXEs on the host and can access `C:`. Copy your files in first, because this removes `/mnt/c`. Add to `/etc/wsl.conf`:

```ini
[automount]
enabled=false

[interop]
enabled=false
appendWindowsPath=false
```

Then run `wsl --shutdown` in PowerShell. This stops all running distros, including Docker Desktop. Afterwards, copy files in through `\\wsl.localhost\Ubuntu-24.04\home\<user>`.

## Usage

```bash
cd ~

# No key: hashes, VT links and strings. Makes no network calls.
./scan-vt.sh -x ~/vendor

# With a key: hash lookup only.
read -rsp 'VT key: ' VT_API_KEY; export VT_API_KEY
./scan-vt.sh -x ~/vendor

# Also upload files VirusTotal has never seen.
./scan-vt.sh -x -u ~/vendor
```

| Option | Meaning |
|---|---|
| `-x` | Unpack archives and installers one level and scan the contents |
| `-u` | Upload unknown files (needs `VT_API_KEY`) |
| `-o DIR` | Output directory; must not exist yet |
| `-h` | Show help |

To get an API key, sign up at virustotal.com, then open the profile menu and choose API key.

## Output

Results go to `vt-results-<timestamp>/`:

- `results.csv`: one row per file
- `strings/<sha256>.txt`: URLs and IPs found in the file (version numbers can look like IPs)

| VT column | Meaning |
|---|---|
| `Found` | VirusTotal already had a report |
| `Uploaded` | Uploaded and analysed in this run |
| `Unknown` | Never seen by VirusTotal. This does not mean clean. |
| `Pending` | Analysis not finished; run again later |
| `NoApiKey` | No key set; open the link by hand |
| `Error: ...` | Lookup or upload failed |

| Signature column | Meaning |
|---|---|
| `Embedded` | A signature is present, but its trust is not validated |
| `NoneEmbedded` | No signature inside the file |
| `Unreadable` | The signature check gave no clear answer |
| `NotChecked` | `osslsigncode` is not installed |
