# Sonset file seal

Seal a file with your company's own certificate authority, and check the seal before you open it.

It adds a signed seal to the end of a file. The seal says who made the file, who it is for and what it is, and it locks in the file's exact contents. Before anyone opens the file, a check confirms that the seal came from your company's own authority, that the company hasn't withdrawn it, and that the file hasn't changed since it was sealed. If something is wrong, the check says so and the file stays closed.

It runs on your own computers. There is no account, no server, no network use and no telemetry.

The Mac and Windows downloads are on the [releases page](https://github.com/nissipululu/file-seal/releases/latest).

## Why I made it

It takes seconds now to make a convincing picture, document or recording, and a real one can be changed without leaving a trace. A company that receives a file still has to decide whether to trust it. Usually that means looking at who sent it, and that stops working the moment the sender's account is faked or taken over.

I wanted a company to be able to seal its own files and check the seal before opening one, using only what it controls: its own certificate authority and its own keys, with no outside service in the middle. Whoever wrote the software holds no keys and sees none of your files.

I'm publishing it as free software so anyone can read the code, test the claims and run it themselves. It is early. Its limits are written down in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md), and I'd rather you find the holes than someone else.

## What a pass means

When the check says VERIFIED:

- The file ends with a seal made by a certificate that your company's authority issued.
- That certificate was valid on the day the seal says the file was sealed, and it may sign documents.
- The company hasn't withdrawn the certificate, and its list of withdrawn certificates is up to date. There is one exception: if the company withdrew the department from a named day (a lost laptop, say) and had this very seal on record before that day, the file still passes, and the check says so.
- The file is, byte for byte, what was sealed.
- The fields in the seal (Made by, Made for, What it is, and the optional ones) are exactly what the department signed.

Anything else is refused with a reason: no seal, a damaged seal, an edited file, a signer your company doesn't recognise, a signer it has withdrawn (unless that exception applies), or a list that is too old to rely on.

## What it doesn't do

- It doesn't hide or encrypt anything.
- A seal doesn't survive anything that rewrites the file. Save it again in another program, or upload it to a site that re encodes pictures, and the seal is gone. The check says so. Since 0.5.0 it can often still tell you which sealed file the copy looks like (see below), but that is never a pass.
- A department that holds its key can choose the date it writes into a seal. When a computer is lost, the program goes by what IT had on record, never by that date.
- It can't tell you whether the contents are true. It tells you who vouched for them and that they haven't changed.

## Files that travel in a ZIP

A seal sits at the very end of a file. PDF, Word, Excel, pictures, sound and video don't mind that, because the programs that open them stop reading before it. Plain text, CSV, HTML, JSON and XML do mind: the seal would show up as odd text, or the file wouldn't open at all.

So those files are sealed inside an ordinary ZIP. `Report.csv` becomes `Report.csv.sealed.zip`, and the file inside is untouched. Check the ZIP first, then open it and take the file out. The seal belongs to the ZIP, so a file you take out no longer carries one.

## When a copy has lost its seal

When a department seals a file, it also leaves a small signed record of the content in the company share. If a file arrives without a seal, the check compares it with those records and tells you what it found: the words match a sealed document, the words are different and where, or it looks like a sealed picture and which part is different.

An answer like that only tells you which file the copy came from. The check still ends with exit code 1, and the Check box still doesn't put the file in `Verified`. It covers Word, Excel and plain text everywhere, and pictures and PDF files on a Mac. Cropped pictures, screenshots and web pages are not recognised.

A record holds a fingerprint of each line of text. Someone who can read the share can guess a short line and test the guess, so if that matters to you, run setup with `--records off`.

## The Mac app

`package.sh` also builds File Seal, a window where you drop a file to check it or seal it. It shows what the program answers and makes no decision of its own. If the answer is unclear, it says nothing was confirmed. On a Mac that isn't set up it can open a practice company, so you can see a good file, a changed one and one that lost its seal before you involve anybody.

## Status

Version 0.5.1. It gives the Mac app a new look. 0.5.0 added content records, the Mac app, a list and certificates that are renewed in time, a copy of the authority, and a way to keep a lost computer's earlier files good. 0.4.1 added the Windows restart.

| Part | State |
| --- | --- |
| Sealing, checking, the company authority, withdrawing a department | Works. The automated checks in this repository cover it. |
| macOS on Apple silicon, with the Keychain and login items | Tried by hand on a real Mac from start to finish. |
| Windows | Version 0.4.1 ran the whole flow on Windows 11 for Arm in a virtual machine (the x64 program under emulation): key in the Windows certificate store (it can't be exported), start at sign in, sealing, checking, the Downloads watch, the on screen message, withdrawing and removal. All the automated checks of that version, including the key store ones, passed there. Neither 0.5.0 nor 0.5.1 has been run on Windows yet. A box that stops (a crash, or someone ending it) is started again by itself by a small supervisor that the Startup file runs. Not tried on a physical Windows computer. The program isn't signed. Windows Defender raised nothing in the lab and no SmartScreen warning appeared, but that was a virtual machine, so a real PC may warn about an unknown publisher until IT allows the file by its fingerprint. |
| Renewing the list and the certificates | The automated checks run it with the date moved forward, through two yearly renewals. The helper also ran as a real login item on a Mac: macOS started it, and started it again after it was ended by force. Nobody signed out and in again for that test. No company has lived through a real year of it yet, and it hasn't been run on Windows. |
| Linux | The library builds. There is no protected key store or login item for Linux, so use `--key-file`. |
| A company that already runs Microsoft AD CS (`seal --store-cert`, `check --system`) | Written, not tried against a real AD CS. |
| Signed downloads | Not yet. The release files are unsigned. Check them against `SHA256SUMS`. |

I sealed real files of these kinds on a Mac and compared what the Mac's own programs read from them before and after: PDF, Word, RTF, ODT, ZIP, JPG, PNG, TIFF, GIF, BMP, HEIC, JPEG 2000, PSD, WEBP, WAV, AIFF, M4A, MP4, MOV and M4V. All read the same. Microsoft's own Word and Excel haven't been tried, and neither has unpacking the ZIP on Windows.

## Try it in five minutes

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download). This trial keeps everything in the current folder: no login items, nothing in your Keychain, nothing sent anywhere.

```bash
git clone https://github.com/nissipululu/file-seal.git
cd file-seal
dotnet build SonsetSeal.Cli -c Release -o out
alias sonsetseal='dotnet out/sonsetseal.dll'

echo "Q3 report. Not for sharing." > report.txt

# 1. The company's IT department makes the authority.
sonsetseal authority init --company "Example Co" --department "IT" --home ./it

# 2. A department makes its own key and a request. The key never leaves this machine.
# It prints a key fingerprint. The department tells IT that fingerprint, in person or by phone.
sonsetseal department request --name "Marketing" --key-file --home ./marketing

# 3. IT signs the request. IT types the department's name again so a look alike name can't slip through,
# and the key fingerprint the department gave, so a request swapped in on the way can't be signed by mistake.
sonsetseal authority sign --request ./marketing/departments/marketing/request.csr.pem --name "Marketing" --key "XXXX XXXX XXXX XXXX" --home ./it

# 4. The department installs the certificate that came back, and seals a file.
sonsetseal department install --cert ./it/authority/issued/marketing-*.pem --home ./marketing
sonsetseal seal report.txt --made-by "Jo Smith" --made-for "Leasing team" --what "Q3 report" --home ./marketing

# 5. Anyone with the company's trust folder can check it.
sonsetseal check report.txt.sealed.zip --trust ./it/trust --home ./reader
```

Put the fingerprint that step 2 printed where the X's are. A text file travels in a ZIP, so the sealed file is `report.txt.sealed.zip`. Change one byte of it and run the check again: it answers `DO NOT OPEN ... The file was changed after it was sealed.` Withdraw the department with `sonsetseal authority revoke --name "Marketing" --reason "laptop lost" --home ./it` and the original file is refused too, with the reason and the date.

Exit codes: 0 when everything passed, 1 when something was refused, 2 when the command itself failed. A failure never looks like a pass.

## Use it in a company

The authority and the trust folder stay with the issuing department (IT). Departments never send a key anywhere. They send a request, and a certificate comes back.

1. IT runs `authority init --company "Example Property Group" --department "IT Department"` once, then `authority share-setup --share "<company share folder>"`. The share setup prints the authority's fingerprint and the exact setup command to give each department. Keep the authority folder, which holds the secret key, off the share.
2. Each department runs one command. IT hands it over with the fingerprint already in it: `setup --share "<company share folder>" --department "Marketing Department" --made-for "Leasing team" --pin-root <fingerprint>`. It makes the department's key in the computer's protected store (the Mac Keychain or the Windows user certificate store), leaves a request in the share, creates the Seal box and Check box folders and starts both at every login. It prints a key fingerprint, which the department tells IT in person or by phone, not through the share.
3. IT approves with `authority approve --name "Marketing Department" --key "<key fingerprint>"`. The department's computer installs its certificate by itself.
4. From then on nobody types anything. Files saved into `Seal box/Drop here` are sealed into `Sealed`. Files that arrive in `Check box/Incoming` land in `Verified`, or in `Rejected` with a note saying why. The Check box also watches the Downloads folder and any folder you add with `--also-watch`, and checks any file there that carries a seal.
5. IT runs `authority autostart --install` once, on the computer that holds the authority. The list of withdrawn certificates is good for 30 days, and when it runs out no file can be confirmed. The helper this starts signs a fresh list every day while that person is signed in, and puts it in the share. On a server nobody signs in to, have the scheduler run `authority run --once` every day. It can't approve or withdraw anybody.
6. Certificates last a year. In the last 30 days the department's computer makes a new key, asks for a new certificate by itself, and shows the new key fingerprint. IT approves it the same way as the first one. The old key keeps sealing until then, and files sealed with it stay good.
7. When a computer is lost, IT runs `authority revoke --name "Marketing Department" --reason "laptop lost" --lost-on 2026-12-18`. The new list reaches every checking computer through the share. What IT's computer had on record before that day stays good, and everything else from that department is refused. Without `--lost-on` everything is refused, and the day can still be given later.
8. IT runs `authority backup --to "<a USB stick>"` once, and again after approving departments. It writes one encrypted file and shows a recovery code that is stored nowhere. If the authority's own computer is lost, `authority restore --from "<that file>"` puts the authority on another one. Without a copy the company would have to start over.

Updating from 0.4? Update IT's computer first. An IT computer on 0.4 can't find the request of an updated department whose name isn't written in plain English letters. A department that chose its own place for the boxes (`--box-folder`) runs its setup command once more, so the Mac app finds them.

The pin in step 2 matters. Everyone who can write into the share could put another authority there, and the pin is what makes a department trust only yours. For a trial on your own you can use `--trust-on-first-use` instead, which trusts whichever authority the share shows first.

`sonsetseal uninstall` stops both boxes, removes their login items and removes the department's keys from the computer. It leaves the authority helper alone; `authority autostart --remove` stops that one. Every file in the box folders stays where it is. Run `sonsetseal` with no arguments for the full list of commands.

## Build and test

```bash
dotnet build -c Release
dotnet run --project SonsetSeal.Tests -c Release            # runs in a temporary folder, no key store
dotnet run --project SonsetSeal.Tests -c Release -- --with-store   # also runs the tests that make a key in your Keychain, then remove it
bash package.sh ./release                                   # Mac program and installer package, Windows zip, SHA256SUMS
```

There are no outside packages. The program uses only what ships with .NET, so there is nothing else to download, audit or keep up to date. The SDK version is pinned in `global.json`, and two builds from the same source give the same program and the same Windows zip, byte for byte. The Mac installer package is the one exception: it records the time it was built, so its own fingerprint differs from build to build, while the program inside it stays the same.

## Reporting a problem

Please report security problems privately, as described in [SECURITY.md](SECURITY.md). Anything else is welcome as an issue or a pull request; see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE). Free to use, change and share, at your own risk, with no warranty. The Sonset name and logo are not part of the license. The Inter typeface in the Mac app is under the SIL Open Font License, included beside it.
