# Digital Forensics Lab

Personal project, December 2026. A self-hosted digital forensics lab built to practice memory, disk, and timeline analysis against realistic evidence. **Phase 1** uses a public CTF-style Windows memory image to practice plugin-based memory analysis and credential recovery. **Phase 2** builds a self-contained simulated incident on a Linux disk image and recovers it cold with Sleuth Kit, including detecting anti-forensic timestamp tampering. Phase 3 (super-timeline analysis with Plaso, combining both evidence sources) is planned next.

## Phase 1: Memory Forensics

## Why MemLabs

[MemLabs](https://github.com/stuxnet999/MemLabs) is a free, public set of memory-forensics CTF challenges with documented, verifiable evidence (published MD5 hashes for each memory image). It's a common training resource in the DFIR community because it forces you to practice real plugin-based memory analysis instead of just reading about it. No real individual's data is involved — "Alissa Simpson" and "SmartNet-PC" are fictional accounts built into the challenge image.

Per CTF etiquette, this write-up documents **methodology and evidence chain only**. It does not publish the final flag content, so the challenge stays intact for anyone else working through it.

## Environment

| Component | Detail |
|---|---|
| Hypervisor | UTM (QEMU), Apple Silicon Mac |
| Analysis VM | Ubuntu 26.04 LTS ARM64, 2 GB RAM, shared network |
| Memory framework | Volatility 3 (2.28.2), installed in a Python venv |
| Evidence image | `MemoryDump_Lab1.raw` — Windows 7 SP1 x64 memory dump (MemLabs Lab 1) |
| Evidence MD5 | `b9fec1a443907d870cb32b048bda9380` (verified against the published hash before analysis) |

![Lab environment — UTM VM details](evidence/01-lab-environment-utm-vm.png)

The image was transferred to the VM over `scp` and hashed immediately on arrival with `md5sum`, matching the hash published alongside the challenge, before any analysis began — standard evidence-integrity practice: confirm you're working from an unaltered copy before you touch it.

## Methodology

### 1. Initial triage — process listing

Started with `windows.pslist` to see what was running when the memory was captured. This immediately surfaced the two processes of interest: `WinRAR.exe` and `DumpIt.exe` (the tool used to capture the memory image itself), alongside the normal Windows 7 process tree.

![windows.pslist output](evidence/02-pslist-processes.png)

### 2. Tool limitation — windows.consoles

Tried to recover command-line console text with `windows.consoles`, which failed with `NotImplementedError: This version of Windows is not supported: 6.1 15.7601!`. This is a genuine Volatility 3 limitation — console-buffer recovery isn't implemented for Windows 7 in this version — not a usage error. Documented and moved on to `windows.cmdline` instead, which doesn't have this restriction.

![windows.consoles NotImplementedError](evidence/03-consoles-notimplemented-limitation.png)

### 3. Locating the artifact — cmdline + filescan

`windows.cmdline` confirmed `WinRAR.exe` had opened `C:\Users\Alissa Simpson\Documents\Important.rar`, and showed `DumpIt.exe` had been run from `C:\Users\SmartNet\Downloads\DumpIt\`. From there, `windows.filescan | grep -i Important` located three in-memory physical offsets for the same file object, confirming the exact file to extract.

![cmdline and filescan locating Important.rar](evidence/04-cmdline-and-filescan-rar-location.png)

### 4. Extraction — windows.dumpfiles

Used `windows.dumpfiles --physaddr <offset>` against each of the three offsets found above. All three carved out identical copies of the archive (confirmed via `file` — RAR archive data, v5 — and `md5sum`, all three outputs matching: `e296c66c1b6ee01b00612b6a2d2ad003`). Matching hashes across independently-carved copies is itself a useful integrity check — it confirms the extraction was deterministic and the data wasn't corrupted in transit.

![dumpfiles extraction and MD5 verification](evidence/05-dumpfiles-rar-extraction-md5.png)

### 5. The archive's own comment holds the key

Listing the archive's metadata with `7z l` revealed the archive carries its own comment: *"Password is NTLM hash(in uppercase) of Alissa's account passwd."* — a deliberate hint built into the challenge, pointing straight at credential recovery as the next step.

![Archive comment with password hint](evidence/06-archive-comment-password-hint.png)

### 6. Tool limitation — windows.hashdump unavailable

The obvious next move, `windows.hashdump`, doesn't exist in this Volatility 3 install — modern Volatility 3 moved hash-dumping out of core into a separate community plugin repository, which (after cloning it to check) also didn't include a hashdump-equivalent plugin for this version. Rather than force a workaround, pivoted to the standard offline alternative: pull the raw SAM and SYSTEM registry hives out of memory and parse them with a dedicated tool outside Volatility.

![windows.hashdump unavailable — full plugin list shown instead](evidence/07-hashdump-plugin-unavailable.png)

### 7. Locating the hives — filescan (not hivelist)

First attempt used `windows.registry.hivelist` to get hive offsets, then tried `windows.dumpfiles --virtaddr` against those — which returned empty results. Those offsets are addresses of the hive's internal `CMHIVE` structure, not a `_FILE_OBJECT`, so `dumpfiles` had nothing to carve. The same technique that worked for the RAR archive — `windows.filescan | grep -i 'config\\SAM\|config\\SYSTEM'` — correctly located the actual SAM and SYSTEM file objects.

![filescan locating SAM/SYSTEM hive file objects](evidence/08-filescan-sam-system-hives.png)

### 8. Hive extraction — windows.registry.hivelist --dump

Rather than retry `dumpfiles` against the new offsets, used `hivelist`'s own `--dump` option, which extracts every registry hive it finds directly — SAM, SYSTEM, SOFTWARE, SECURITY, DEFAULT, BCD, and each user's `NTUSER.DAT`/`UsrClass.dat` — in one pass. Confirmed via `ls -la` that both `registry.SAM.*.hive` (64 KB) and `registry.SYSTEM.*.hive` (9.4 MB) came out intact.

![hivelist --dump extracting all registry hives](evidence/09-hivelist-dump-success.png)

### 9. Credential recovery — Impacket secretsdump

Installed Impacket (`secretsdump.py`) in an isolated venv and ran it in **LOCAL** mode against the extracted SAM + SYSTEM hive pair — the standard offline technique for pulling local account NTLM hashes without needing a live target or domain context. It returned every local account on the box, including Alissa Simpson's NTLM hash.

![secretsdump recovering Alissa Simpson's NTLM hash](evidence/10-secretsdump-ntlm-hash-recovered.png)

### 10. Decrypting the archive

7-Zip's bundled RAR decoder couldn't handle this archive's RAR5 compression method (`Unsupported Method`), so switched to the dedicated `unrar` tool. It prompted for the archive password as expected; entered the recovered NTLM hash in uppercase, per the archive's own comment.

![unrar prompting for the password, per the archive's comment](evidence/11-unrar-archive-comment-password-prompt.png)

### 11. Result

The password was correct — `unrar` extracted the archive's single contained file cleanly (`All OK`). The recovered file was pulled off the analysis VM via `scp` for viewing, keeping the extraction and viewing steps separate, the way you'd keep a forensic working copy separate from a viewing copy in a real case.

![Successful extraction — "All OK"](evidence/12-flag-extraction-success.png)

## Findings summary

| Step | Technique | Result |
|---|---|---|
| Evidence integrity | `md5sum` against published hash | Confirmed unaltered image before analysis |
| Process triage | `windows.pslist` | Identified `WinRAR.exe`, `DumpIt.exe` in memory |
| Command-line recovery | `windows.cmdline` | Recovered full command lines and file paths |
| Artifact location | `windows.filescan` | Located physical offsets of `Important.rar` and registry hives |
| File carving | `windows.dumpfiles --physaddr` | Extracted RAR archive from memory, verified via MD5 |
| Hive extraction | `windows.registry.hivelist --dump` | Extracted SAM/SYSTEM hives directly |
| Credential recovery | Impacket `secretsdump.py` (LOCAL mode) | Recovered local account NTLM hashes |
| Archive decryption | `unrar` with recovered NTLM hash | Decrypted password-protected evidence file |

## Tool limitations encountered (and how they were handled)

- **`windows.consoles`** — not implemented for Windows 7 in this Volatility 3 version. Worked around with `windows.cmdline`.
- **`windows.hashdump`** — removed from Volatility 3 core; the `community3` plugin repo also didn't include an equivalent for this setup. Worked around with manual hive extraction + Impacket `secretsdump.py`.
- **`windows.dumpfiles --virtaddr`** against `hivelist` offsets — wrong address type (hive structure, not file object), produced no output. Resolved by using `windows.filescan` to find the correct file-object offsets, and `hivelist --dump` to do the actual extraction.
- **7-Zip's RAR decoder** — couldn't decode this archive's RAR5 compression method. Resolved with the dedicated `unrar` package.

## Reproduce

```bash
# Verify evidence integrity
md5sum MemoryDump_Lab1.raw   # expect b9fec1a443907d870cb32b048bda9380

# Triage
vol -f MemoryDump_Lab1.raw windows.pslist
vol -f MemoryDump_Lab1.raw windows.cmdline

# Locate and extract the archive
vol -f MemoryDump_Lab1.raw windows.filescan | grep -i important
vol -f MemoryDump_Lab1.raw -o ./out windows.dumpfiles --physaddr <offset>

# Extract registry hives
vol -f MemoryDump_Lab1.raw -o ./out windows.registry.hivelist --dump

# Recover NTLM hashes
secretsdump.py -sam registry.SAM.*.hive -system registry.SYSTEM.*.hive LOCAL

# Decrypt the archive with the recovered NTLM hash (uppercase)
unrar x Important.rar
```

## Evidence

| # | File | Description |
|---|---|---|
| 1 | `evidence/01-lab-environment-utm-vm.png` | Analysis VM configuration (UTM/QEMU) |
| 2 | `evidence/02-pslist-processes.png` | Full process listing from memory |
| 3 | `evidence/03-consoles-notimplemented-limitation.png` | Volatility 3 Windows 7 console-recovery limitation |
| 4 | `evidence/04-cmdline-and-filescan-rar-location.png` | Command lines + file location via filescan |
| 5 | `evidence/05-dumpfiles-rar-extraction-md5.png` | Archive carved from memory, MD5-verified |
| 6 | `evidence/06-archive-comment-password-hint.png` | Archive's embedded password hint |
| 7 | `evidence/07-hashdump-plugin-unavailable.png` | Confirming hashdump isn't available in this build |
| 8 | `evidence/08-filescan-sam-system-hives.png` | Locating SAM/SYSTEM hive file objects |
| 9 | `evidence/09-hivelist-dump-success.png` | All registry hives extracted successfully |
| 10 | `evidence/10-secretsdump-ntlm-hash-recovered.png` | NTLM hash recovered offline via Impacket |
| 11 | `evidence/11-unrar-archive-comment-password-prompt.png` | Decrypting the archive with the recovered hash |
| 12 | `evidence/12-flag-extraction-success.png` | Successful extraction confirmation |

## Notes and scope (Phase 1)

- This write-up intentionally omits the archive's decrypted contents — this is a public CTF, and publishing the answer would spoil it for others. The methodology and full evidence chain above are what a real forensic report would contain regardless.

---

## Phase 2: Disk Forensics

Public disk images with trustworthy, documented answer keys are harder to come by than memory images, and the licensing on many is murky. So for this phase, the scenario was built from scratch: a small Linux disk image, populated with a realistic mix of normal user activity and a simulated attacker's actions (dropped tool, cleanup, anti-forensic timestamp tampering), then unmounted and analyzed cold with Sleuth Kit — the same way a real acquired disk image would be handled.

### Environment

| Component | Detail |
|---|---|
| Analysis VM | Same Ubuntu 26.04 LTS ARM64 VM used in Phase 1 |
| Tooling | The Sleuth Kit (`fsstat`, `fls`, `ils`, `mactime`) |
| Evidence image | `evidence.img` — 512 MB raw ext4 filesystem, built and populated in this lab |
| Evidence MD5 | `1582a10b70ad922f522992e9b2e3d497` (recorded immediately after unmounting, before any analysis) |

### Methodology

#### 1. Building the scenario

Created a 512 MB raw disk image, attached it as a loop device, and formatted it ext4. Populated it with two kinds of activity: normal, longstanding user files (`budget.txt`, `notes.txt`, dated October) and a simulated attacker sequence — a persistence script (`agent.sh`) dropped into a hidden cache directory, a fake beacon log (`app.log`) written to represent the script "running," then the script deleted to cover tracks, leaving behind one more file (`.helper`) with its timestamp deliberately backdated to January 2024 to look older than it actually is.

![Evidence disk created and mounted](evidence/phase2-disk-forensics/01-evidence-disk-created-mounted.png)
![Scenario populated — normal activity, dropped tool, and cleanup](evidence/phase2-disk-forensics/02-scenario-populated.png)

#### 2. Taking the evidence offline

Unmounted the filesystem and detached the loop device, then immediately hashed the raw image — the same evidence-integrity step as Phase 1, establishing a baseline before any analysis tool touches the file.

![Unmounting and hashing the evidence image](evidence/phase2-disk-forensics/03-unmount-evidence-hash.png)

#### 3. Filesystem and directory triage

`fsstat` confirmed the filesystem structure (ext4, single volume, no partition table), and `fls -rp` produced a full recursive directory listing. Notably, the deleted `agent.sh` did **not** show up as a `*`-marked deleted entry the way a classic ext2/FAT tutorial would suggest — on this ext4 filesystem, `rm` removed the directory entry outright rather than leaving a recoverable stub behind.

![fsstat and fls output](evidence/phase2-disk-forensics/04-fsstat-fls-listing.png)

#### 4. Pivoting to inode-level recovery

Since the directory entry was gone, tried recovering the file at the inode level with `ils -e` (list unallocated/freed inodes). This is where it got more interesting: the inodes in the range where `agent.sh` should have lived were either still allocated to live files or **fully zeroed** — this ext4 configuration clears inode metadata (including the classic `dtime` field) on deletion, rather than preserving a recoverable record the way older filesystem tutorials describe. A real, useful finding about how modern ext4 differs from textbook examples.

![ils showing cleared inode metadata, not a recoverable dtime stub](evidence/phase2-disk-forensics/05-ils-inode-metadata-cleared.png)

#### 5. Content carving — confirming the data is genuinely gone

With inode metadata cleared, tried the next fallback: searching the raw image directly for unique strings from the deleted script's known content (`grep -a -b` across the whole 512 MB image). No matches, for multiple distinct strings. Combined with the timing (two more files were written to the same directory immediately after the script was deleted), this confirms the data blocks were already reused — a legitimate lesson about recovery windows: the opportunity to recover deleted content on a small, actively-written filesystem can close within moments.

![Content search returning no matches — blocks already reused](evidence/phase2-disk-forensics/06-content-carving-overwritten.png)

#### 6. The timeline reveals what the content couldn't: timestomping

Built a MAC(B) timeline with `fls -rpm` (bodyfile) piped into `mactime`. This is where the case comes together. `.helper`'s **M**odified and **A**ccessed timestamps read `Jan 01 2024` — exactly what `touch -d` was told to set. But its **C**hanged (metadata-change) and **B**irth timestamps — fields `touch` cannot forge — read `Dec 10 2026 00:00:43`, matching the exact moment the rest of the incident happened (same timestamp as `budget.txt`/`notes.txt`'s ctime update, the `.sysupdate` directory's creation, and `app.log`'s full MACB). That split between a forged M/A pair and an honest C/B pair is the textbook signature of timestomping, and the timeline ties the whole incident to one real moment despite the attacker's attempt to make one file look two years older than it is.

![mactime timeline exposing the M/A vs C/B timestamp split](evidence/phase2-disk-forensics/07-mactime-timestomp-detected.png)

### Findings summary (Phase 2)

| Step | Technique | Result |
|---|---|---|
| Evidence integrity | `md5sum` immediately after unmount | Established baseline hash before analysis |
| Filesystem triage | `fsstat`, `fls -rp` | Confirmed structure; deleted file left no directory-entry trace |
| Inode-level recovery attempt | `ils -e` | Found inode metadata cleared on delete (not a classic recoverable dtime stub) |
| Content recovery attempt | `grep -a -b` across the raw image | Confirmed content blocks already overwritten by subsequent writes |
| Timeline reconstruction | `fls -rpm` + `mactime` | **Detected timestomping** — M/A timestamps backdated to 2024, but C/B timestamps exposed the true Dec 2026 activity |

### Reproduce (Phase 2)

```bash
# Build and populate the scenario disk (see methodology above for exact contents)
dd if=/dev/zero of=evidence.img bs=1M count=512
sudo losetup -fP evidence.img
sudo mkfs.ext4 /dev/loopX
sudo mount /dev/loopX /mnt/evidence
# ... populate files, then:
sudo umount /mnt/evidence
sudo losetup -d /dev/loopX
md5sum evidence.img

# Analyze cold
fsstat evidence.img
fls -rp evidence.img
ils -e evidence.img

# Attempt content recovery
grep -a -b -o "<unique string>" evidence.img

# Build and inspect the MAC(B) timeline
fls -rpm / evidence.img > bodyfile.txt
mactime -b bodyfile.txt -d > timeline.csv
```

### Evidence (Phase 2)

| # | File | Description |
|---|---|---|
| 1 | `evidence/phase2-disk-forensics/01-evidence-disk-created-mounted.png` | Evidence disk created, formatted, and mounted |
| 2 | `evidence/phase2-disk-forensics/02-scenario-populated.png` | Simulated incident populated on the disk |
| 3 | `evidence/phase2-disk-forensics/03-unmount-evidence-hash.png` | Evidence unmounted and hashed before analysis |
| 4 | `evidence/phase2-disk-forensics/04-fsstat-fls-listing.png` | Filesystem structure and directory listing |
| 5 | `evidence/phase2-disk-forensics/05-ils-inode-metadata-cleared.png` | Inode-level recovery attempt — metadata cleared on delete |
| 6 | `evidence/phase2-disk-forensics/06-content-carving-overwritten.png` | Raw content search confirming blocks were overwritten |
| 7 | `evidence/phase2-disk-forensics/07-mactime-timestomp-detected.png` | MAC(B) timeline exposing the timestomped file |

---

## Phase 3: Super-Timeline Analysis (Plaso)

Phase 2 built a MAC(B) timeline by hand with Sleuth Kit's `fls`/`mactime`. Phase 3 repeats that analysis with Plaso — the industry-standard super-timeline tool used in real DFIR casework — against the same Phase 2 disk image, to see whether an independent, far more comprehensive tool corroborates the timestomping finding, and to practice the `log2timeline`/`psort` workflow end to end.

### Environment

| Component | Detail |
|---|---|
| Analysis VM | Same Ubuntu 26.04 LTS ARM64 VM used in Phases 1 and 2 |
| Tooling | Plaso 20261027 (`log2timeline`, `psort`), installed via pip in an isolated venv |
| Evidence image | Same `evidence.img` from Phase 2 (MD5 `1582a10b70ad922f522992e9b2e3d497`) |

### Methodology

#### 1. Installing Plaso

Installed Plaso in its own virtual environment, same pattern as Impacket in Phase 1. It pulled in a large dependency tree (`pytsk3`, `dfwinreg`, `dfvfs`, and dozens of format-specific parser libraries), reflecting how many artifact types Plaso knows how to parse beyond plain filesystem timestamps.

![Plaso installed successfully with its full dependency tree](evidence/phase3-timeline-plaso/01-plaso-installed.png)

#### 2. Running log2timeline against the disk image

Ran `log2timeline` directly against the raw `evidence.img`, which Plaso recognized as a storage media image and parsed with two worker processes in parallel, extracting 12 events across 13 sources in about 7 seconds.

![log2timeline processing the evidence image](evidence/phase3-timeline-plaso/02-log2timeline-success.png)

A minor tooling note: this version of Plaso installs its console scripts without the `.py` suffix (`log2timeline`, not `log2timeline.py`), and `psort` takes its storage file as a positional argument rather than a `--storage-file` flag — both differ from older documentation/tutorials online, so worth checking `--help` against the installed version rather than assuming flag names.

#### 3. Converting to a readable timeline with psort

Ran `psort` against the resulting `.plaso` storage file to produce a dynamic CSV timeline, normalized to UTC — 49 total rows, covering creation, content modification, metadata modification, and last-access events for every file and directory on the image.

![psort output — full dynamic timeline](evidence/phase3-timeline-plaso/03-psort-full-timeline.png)

#### 4. Independent corroboration of the timestomping finding

Filtered the Plaso timeline down to just the `.helper` file's events, and the result matches Phase 2's `mactime` finding exactly — using a completely independent tool with its own filesystem parser:

| Timestamp | Plaso's label | What it means |
|---|---|---|
| `2024-01-01T00:00:00` | Content Modification Time | Forged — set by the attacker's `touch -d` |
| `2024-01-01T00:00:00` | Last Access Time | Forged — same backdating |
| `2026-12-10T00:00:43.339636` | Creation Time | Honest — can't be set by `touch` |
| `2026-12-10T00:00:43.350470` | Metadata Modification Time | Honest — can't be set by `touch` |

Two unrelated tools, one built around inode-level bodyfiles and one around full artifact parsing, independently arriving at the same split is meaningfully stronger evidence than either tool's output alone — exactly the kind of cross-validation a real forensic report should show.

![Plaso timeline confirming the same M/A vs C/B split mactime found](evidence/phase3-timeline-plaso/04-helper-timestomp-corroborated.png)

### A note on combining evidence sources

The original goal for this phase was to merge artifacts from Phase 1 (the Windows memory image) and Phase 2 (this disk image) into one master timeline — the real-world technique for cases where multiple evidence sources exist for the same incident. Since MemLabs Lab 1 and this self-built disk scenario are unrelated evidence sets (different machines, different fictional timelines — one in December 2019, one in December 2026), merging their timestamps into a single sorted CSV wouldn't represent anything real, so that step is intentionally left undone here rather than manufacturing a misleading combined view. The mechanics are straightforward when the sources do belong to the same case: normalize each source's events to a common schema (timestamp, source, description) and timezone, concatenate, and sort — the same thing `psort` and `mactime` already do internally for a single source.

### Findings summary (Phase 3)

| Step | Technique | Result |
|---|---|---|
| Tool installation | `pip install plaso` in an isolated venv | Installed full Plaso stack (`pytsk3`, `dfwinreg`, `dfvfs`, format parsers) |
| Super-timeline generation | `log2timeline` against the raw disk image | 12 events extracted across 13 sources |
| Timeline export | `psort -o dynamic` | 49-row human-readable CSV timeline, normalized to UTC |
| Cross-validation | Comparing Plaso's output to Phase 2's `mactime` output | **Independently corroborated** the `.helper` timestomping finding |

### Reproduce (Phase 3)

```bash
python3 -m venv ~/plaso-venv
~/plaso-venv/bin/pip install plaso

~/plaso-venv/bin/log2timeline --storage-file evidence.plaso evidence.img
~/plaso-venv/bin/psort -o dynamic -w timeline_plaso.csv --output_time_zone UTC evidence.plaso

grep "helper" timeline_plaso.csv
```

### Evidence (Phase 3)

| # | File | Description |
|---|---|---|
| 1 | `evidence/phase3-timeline-plaso/01-plaso-installed.png` | Plaso and its dependency stack installed |
| 2 | `evidence/phase3-timeline-plaso/02-log2timeline-success.png` | log2timeline processing the disk image |
| 3 | `evidence/phase3-timeline-plaso/03-psort-full-timeline.png` | Full dynamic CSV timeline output |
| 4 | `evidence/phase3-timeline-plaso/04-helper-timestomp-corroborated.png` | Plaso independently confirming the timestomped file |

## Notes and scope (overall)

- Phase 1 (memory), Phase 2 (disk), and Phase 3 (super-timeline) are complete. All three phases ran in the same self-hosted lab environment (UTM/Ubuntu ARM64 VM), using a mix of a public CTF image (Phase 1) and a self-built scenario (Phases 2-3) to practice both ends of DFIR practice: solving a known-answer challenge, and investigating a scenario with no answer key at all.
