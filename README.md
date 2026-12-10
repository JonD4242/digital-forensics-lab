# Digital Forensics Lab — Memory Analysis (Phase 1)

Personal project, December 2026. A self-hosted digital forensics lab built to practice memory, disk, and timeline analysis against realistic Windows evidence. This document covers **Phase 1: memory forensics**, using a public CTF-style memory image (MemLabs Lab 1) to practice the exact workflow used in real DFIR/IR work — process and command-line triage, locating and carving out artifacts of interest from a raw image, recovering credential material from on-disk registry hives, and using that material to access evidence under password protection.

Phases 2 (disk forensics) and 3 (timeline analysis), using the same lab environment, are planned next and will be added to this repo.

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

## Notes and scope

- This write-up intentionally omits the archive's decrypted contents — this is a public CTF, and publishing the answer would spoil it for others. The methodology and full evidence chain above are what a real forensic report would contain regardless.
- Phase 1 (memory) is complete. Phases 2 (disk forensics, via Sleuth Kit) and 3 (timeline analysis, via Plaso) are planned next in this same lab environment.
