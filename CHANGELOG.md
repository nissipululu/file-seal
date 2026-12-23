# Changelog

## 0.5.1

The Mac app has a new look. Sealing and checking work the same as in 0.5.0, and computers on 0.5.0 and 0.5.1 work together, so you can update them in any order.

- When you check one file, the answer now stands on its own coloured panel in large type, with the file name, the reason and the next step. The proof is underneath.
- Each screen has one main button. Everything else you can do there is plain text beside it.
- In a list, a file you click opens inside its own card and shows the whole reason. Only the files that failed or couldn't be checked get a solid red badge.
- The area where you drop files fills the free space in the window.
- The hint in an empty field is darker, so it's easier to read.
- The tests no longer count the folder they run in as something left behind.
- Not run on Windows yet, like 0.5.0. The Windows program differs from 0.5.0 only in its version number.

## 0.5.0

A copy that lost its seal can now often be recognised, the Mac has an app, and the company's list renews itself while the person who set it up signs in on IT's computer at least once in 30 days.

Before this version all checking stopped 30 days after IT last published the list of withdrawn certificates, and a department could not renew its certificate after a year. If you run 0.4, do two things on the computer that holds the authority: update it, then run `sonsetseal authority autostart --install`.

- The authority helper (`authority autostart --install`) signs a fresh list of withdrawn certificates every day while the person who set it up is signed in, and puts it in the company share. `authority run --once` does one look, for a scheduler. Checking computers warn when a list is in the last third of its life.
- A department's computer asks for a new certificate by itself in the last 30 days, with a new key. IT approves it by the key fingerprint, as before. The old key seals until the new certificate is in, and nothing is withdrawn, so files sealed before stay good.
- `department renew` does the same by hand for a company without a share.
- When a certificate has run out, files wait in `Drop here`. They used to go to `Problems`.
- `authority approve` and `authority sign` accept a second certificate for a department only in the last 30 days of the first one.
- `authority publish` and `authority revoke` keep the length the list already had. They used to go back to 30 days.
- Two commands that change the authority at the same moment now wait for each other, so a withdrawal can't be lost. An authority restored from an old backup takes in the withdrawals it finds in the share.
- Nothing is written to the place of a share that isn't connected.

- A lost computer no longer spoils a department's earlier files. Each department leaves the fingerprints of its seals in the share, signed. IT's helper writes down when it first saw each one, and `authority revoke --name NAME --lost-on DAY` keeps those from before that day good. Checking computers on 0.4 don't know about this and refuse all of them, which is the safe side.
- `authority backup` and `authority restore`: an encrypted copy of the authority with a recovery code, for the day IT's own computer is lost.
- Plain text, CSV, HTML, JSON, XML and other files that a seal would damage are now sealed inside a ZIP (`Report.csv.sealed.zip`). A sealed `.txt` used to show the seal's code at its end. 0.4 checks these ZIP files too.
- Department and company names in any alphabet work. Two names that look alike to the program, such as "R&D" and "R D", no longer overwrite each other's request.
- Files such as `README.txt`, or names that begin with a dot or `~`, are no longer passed over without a word in `Drop here` and `Incoming`.
- Update IT's computer first. An IT computer on 0.4 can't find the request of an updated department whose name isn't written in plain English letters.
- A department that chose its own place for the boxes (`--box-folder`) runs its setup command once more after updating, so the Mac app finds them.

- Content records: sealing leaves a small signed description of the content in the company share. A file with no seal, or a broken one, is compared with them, and the check says what matches and what is different. A match is never a pass. `--records off` leaves them out.
- File Seal, a Mac app to check and seal by dropping files, join a company with the line IT sends, and try everything in a practice company first.
- A plain `check FILE` on a department's computer now trusts what its own Check box trusts, so it needs no `--trust`.
- The Mac package installs the app in Applications. The `sonsetseal` command is a link to the program inside it.
- The note for IT is now called `FOR_IT.txt`.
- Built with the .NET 10.0.16 runtime, which carries Microsoft's security fixes since 0.4.1.
- A login item made by a program started as `dotnet sonsetseal.dll` now starts the program. It used to start only `dotnet`.
- The tests no longer write anything into the real home folder.
- Not run on Windows yet. Pictures and PDF files are compared on a Mac only.

## 0.4.1

A small release on top of 0.4.0. A box that stops on Windows now starts again by itself, and the automated checks pass on Windows.

Windows

- A box that stops on Windows (a crash, or someone ending it) now starts again by itself. The Startup file runs a small supervisor that starts the box again after 10 seconds, then 20, 40 and so on up to 5 minutes if it keeps falling over, and writes each restart to the box log. Removing the login item, or running `uninstall`, stops the supervisor and the box together.
- The Startup file is written so that user names with accents, such as José, work.
- `uninstall` also stops the box of a login item that it only finds in the Startup folder.
- All the automated checks pass on Windows (358 of 358, and 377 on a Mac). The earlier failures were four wrong tests, not faults in the program: a file name Windows refuses, a hidden file rule, a file that cannot be replaced while it is open, and a difference in wording. One new check now judges partly downloaded files the same way on both systems.
- The Windows zip is now the same bytes every time it is built from the same source, like the two programs already were.

## 0.4.0 (first public release)

The tool existed as a private project before this. This is the first published version, after two rounds of code review. Here is what the review changed.

Security

- An arriving file is moved by a rename into a private folder, checked there, and that same file moves on to Verified or Rejected. A file can't change between the check and the move, and nothing is copied.
- Setup needs the company authority's fingerprint (`--pin-root`) and keeps it. Trusting whichever authority the share shows first is now a choice you have to make out loud (`--trust-on-first-use`).
- `authority approve` needs the department's key fingerprint (`--key`), so a request swapped in the share can't be approved by mistake.
- A certificate found in the share is installed only if the pinned authority issued it and it is for the right department and key.
- Trust files copied from the share are read once, size limited, link free, checked against the pin and the authority's signature, and written in one step. An older list never replaces a newer one.
- A failed publish to the share is an error now, not a silent success.
- A file name can no longer turn the Windows pop up message into code.
- Links and named pipes in the box folders are refused or given up on. One bad file can't stop a box or crash it in a loop.
- A pin that is empty or not a fingerprint is an error. A damaged memory of list numbers is kept aside and rebuilt instead of quietly switching the protection off.
- Crafted seals (dates out of range, very long chains, odd data) are refused and never crash the check. Weak keys are refused.
- Names with invisible letters or stacked marks are refused. Box folders are created readable by the owner only.
- The sealer reads the file once, writes through a short private temporary name, and applies the same field rules as the checker.
- The options that let a test pick the date can't be switched on from the environment any more.

Things you'll notice

- Setup and approve take the extra option described above. `authority share-setup` prints the exact setup command to hand to each department.
- Dates a person reads use the computer's own time zone ("Oct 26, 2026 8:05 PM local time"). Dates stored inside seals, lists and logs stay in UTC.
- A file that can't be confirmed (for example the company's list ran out) now stays in Incoming with a warning instead of moving to Rejected.
- Version 1 seals, from an early prototype, aren't accepted any more. They get a plain refusal.
- The tests don't touch your key store unless you add `--with-store`.

Building

- The SDK version is pinned, builds are repeatable, and warnings are errors. `package.sh` writes a `SHA256SUMS` file.
