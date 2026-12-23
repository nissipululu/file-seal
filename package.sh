#!/bin/bash
# Builds what a client's IT department needs, with nothing to buy: the Mac program, a Mac installer package,
# the Windows program in a zip, the fingerprints IT puts on its allow list, and a plain note for IT.
# Usage: bash package.sh OUTPUT_FOLDER [VERSION]
# Nothing here is signed. Signing and notarization are the paid steps.
# Two builds of the same source give the same program, byte for byte (see Directory.Build.props).
set -euo pipefail
OUT="${1:?Give an output folder, for example: bash package.sh ~/Desktop/release}"
VERSION="${2:-$(sed -n 's|.*<Version>\(.*\)</Version>.*|\1|p' "$(dirname "$0")/Directory.Build.props")}"
HERE="$(cd "$(dirname "$0")" && pwd)"
DOTNET="${DOTNET:-$(command -v dotnet || echo "$HOME/.dotnet/dotnet")}"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
mkdir -p "$OUT"

for rid in osx-arm64 win-x64; do
  "$DOTNET" publish "$HERE/SonsetSeal.Cli" -c Release -r "$rid" --self-contained true \
    -p:PublishSingleFile=true -p:Version="$VERSION" -o "$OUT/$rid" > /dev/null
done

# The Mac app: the window, the program and the reader for pictures and PDF files, all in one folder (needs Xcode's command line tools).
mkdir -p "$OUT/reader"
swiftc -O -target arm64-apple-macos13.0 "$HERE/SonsetSeal.Reader.Mac/main.swift" -module-name SonsetSealReader -o "$OUT/reader/sonsetseal-reader"
bash "$HERE/SonsetSeal.Window.Mac/build.sh" "$OUT" "$OUT/osx-arm64/sonsetseal" "$OUT/reader/sonsetseal-reader" "$VERSION" > /dev/null

# Mac installer package: puts the app in Applications, and the command "sonsetseal" in /usr/local/bin as a link to the program inside it, so there is
# one program and one version. IT pushes it with Jamf or an Intune unmanaged PKG.
rm -rf "$OUT/pkgroot" && mkdir -p "$OUT/pkgroot/usr/local/bin" "$OUT/pkgroot/Applications"
cp -R "$OUT/File Seal.app" "$OUT/pkgroot/Applications/File Seal.app"
ln -s "/Applications/File Seal.app/Contents/Helpers/sonsetseal" "$OUT/pkgroot/usr/local/bin/sonsetseal"
xattr -cr "$OUT/pkgroot" 2>/dev/null || true
# A fixed date on every file that goes into an archive, so the same source gives the same zip, not only the same program.
# The Mac package is the exception. What is inside it is the same every time, but pkgbuild writes its own build time into the
# package file, so the package's fingerprint changes with every build. The fingerprint of the program inside it does not.
STAMP=202601010000
find "$OUT/pkgroot" "$OUT/File Seal.app" -exec touch -h -t "$STAMP" {} + 2>/dev/null || true
# Without this list macOS may install the app over any other copy of it, for example one in Downloads, instead of in Applications.
pkgbuild --analyze --root "$OUT/pkgroot" "$OUT/parts.plist" > /dev/null
plutil -replace 0.BundleIsRelocatable -bool NO "$OUT/parts.plist"
pkgbuild --root "$OUT/pkgroot" --component-plist "$OUT/parts.plist" --identifier ca.sonset.sealtool --version "$VERSION" --install-location / \
  "$OUT/SonsetSeal-$VERSION-mac.pkg" > /dev/null 2> >(grep -v 'write: Permission denied' >&2)
# (On this Mac pkgbuild prints 'write: Permission denied' and adds harmless ._ attribute files, because macOS marks every
#  file made by a tracked process with a protected attribute. The package is fine; it is only untidy.)

# Windows: the program in a zip. No installer script on purpose, many companies run scripts in a restricted mode.
rm -f "$OUT/SonsetSeal-$VERSION-windows-x64.zip"
touch -t $STAMP "$OUT/win-x64/sonsetseal.exe"
( cd "$OUT/win-x64" && zip -X -q "../SonsetSeal-$VERSION-windows-x64.zip" sonsetseal.exe )

MAC_HASH="$(shasum -a 256 "$OUT/osx-arm64/sonsetseal" | cut -d' ' -f1)"
WIN_HASH="$(shasum -a 256 "$OUT/win-x64/sonsetseal.exe" | cut -d' ' -f1)"
PKG_HASH="$(shasum -a 256 "$OUT/SonsetSeal-$VERSION-mac.pkg" | cut -d' ' -f1)"
READER_HASH="$(shasum -a 256 "$OUT/File Seal.app/Contents/Helpers/sonsetseal-reader" | cut -d' ' -f1)"
WINDOW_HASH="$(shasum -a 256 "$OUT/File Seal.app/Contents/MacOS/File Seal" | cut -d' ' -f1)"
ZIP_HASH="$(shasum -a 256 "$OUT/SonsetSeal-$VERSION-windows-x64.zip" | cut -d' ' -f1)"

cat > "$OUT/FOR_IT.txt" <<EOF
Sonset file seal $VERSION: note for the IT department

WHAT IT IS
One small program with no installer service and no account. On a Mac it also comes with a window, the app File Seal, that shows
what the program answers and decides nothing itself. It lets a company seal files with its own certificate
authority and check the seal before a file is opened. If you use the automatic folders (below), it runs two small
background programs in the user's own login session, one for the Seal box and one for the Check box, started by a login item.
On Windows each box also has a small supervisor (the same sonsetseal.exe, started with the word "supervise") that starts the box
again if it ever stops, so Task Manager shows two sonsetseal.exe entries per box.
On the one computer that holds the company's authority there is a third small program, the authority helper (see KEEP IT RUNNING).
It holds no data of ours. Sonset runs nothing for you and keeps no keys, certificates or files.

WHAT IT DOES ON THE NETWORK
Nothing, in the standard setup (the company's own trust folder on disk). In the Microsoft AD CS setup it asks the
company's own certificate revocation list for the signer's certificate, and only after the chain has been proven to end at
the company's own root. It sends no usage data, no telemetry and nothing to Sonset. The window asks nothing from the network either.
If the company share is a network folder, reading and writing that folder is the only traffic.

WHAT IT KEEPS ABOUT YOUR FILES (please read this one)
A seal is lost when a file is saved again, exported or sent through a chat program. So that such a copy can still be recognised,
each department leaves a small signed content record of every file it seals in the folder Records of the company share. The file
itself is never copied there. A record holds the details typed into the seal, fingerprints of the words, line by line, or a coarse
description of a picture (a few hundred numbers, not the picture).
A fingerprint cannot be turned back into words, but a short line can be guessed: someone who can read the share and suspects that a
line says "Rent 2,400" can test that guess. If that matters for a department, add --records off to its setup command. Sealing and
checking work the same without records. Only copies that lost their seal are then no longer recognised.
A second small file, in Requests, Seals, tells the issuing department which seals a department made. It holds fingerprints of the seals only:
no file name, no words, no details. It is what keeps a department's earlier files good if its computer is lost (see A LOST COMPUTER).
Departments need to write into two folders of the share, Requests and Records. Keep Trust and Certificates writable by the issuing
department alone.
A record only ever says that a file looks like something the company sealed. It never counts as a passed check. It covers Word,
Excel and plain text files on every computer, and pictures and PDF files on a Mac. On Windows this version does not compare
pictures and PDF files yet, and says so. Cropped pictures and screenshots are not recognised.

FILES THAT ARE SEALED INSIDE A ZIP
PDF, Word, Excel, pictures, sound and video carry the seal at their own end and open as before. Plain text, CSV, HTML, JSON and XML files
would be damaged by that, so they are sealed inside an ordinary ZIP: Report.csv becomes Report.csv.sealed.zip. The file inside is
untouched. Check the ZIP first, then open it. A file taken out of the ZIP carries no seal any more.

UPDATING FROM VERSION 0.5.0
Only the Mac window looks different. Computers on 0.5.0 and 0.5.1 work together, so update them in any order.

UPDATING FROM VERSION 0.4
Update the computer that holds the authority first, then the departments. An authority on 0.4 cannot find the request of an updated
department whose name is not written in plain English letters. Checking computers on 0.4 keep working, also with the new ZIP files.
A department whose boxes are in a folder you chose yourself (--box-folder) runs its setup line once more after the update. Until then the
window does not find them. Nothing it has is lost by that.

WHAT YOU PROVIDE
- An issuing department inside the company runs the authority (authority init, authority sign, authority revoke).
- The trust folder the authority publishes goes to every checking computer.
- The person who looks after the authority signs in on that computer regularly, with the authority helper set up. Please read the next section.

KEEP IT RUNNING (two dates to know)
1. The list of withdrawn certificates is good for 30 days. When it runs out, no file in the company can be confirmed, on purpose:
a list that old could be hiding a stolen computer. So a fresh one has to be signed before then. Run this once on the computer that
holds the authority, signed in as the person who looks after it:
  sonsetseal authority autostart --install
It starts the authority helper now and at every login. The helper signs a fresh list every day, puts it in the company share, and
tries again every minute if the share cannot be reached. It approves nobody and withdraws nobody. It runs while that person is
signed in (a locked screen is fine). A computer that is off or signed out for a while does no harm, as long as the person signs in again
within the 30 days. On a server that nobody signs in to, let the scheduler run this every day instead: sonsetseal authority run --once
If the computer's date is behind, the helper signs nothing and says so, because a list with an old date would stop every check.
Checking computers warn their users when the list has less than ten days left. The helper writes how things stand to status.txt in the folder .sonsetseal/authority-helper, and "authority list"
says it too. To stop it, use --remove instead of --install.
If you do not use a company share, the helper still signs the list, but you have to copy the trust folder to every checking computer
yourself before the 30 days are over.
A longer list is possible (authority publish --list-days 90, and the helper keeps that length). It also gives a stolen computer that
much longer on any checking computer that cannot see the share.
2. A department's certificate is good for one year. In its last 30 days the department's Seal box makes a new key by itself, puts the
request in the share and shows the department the new key fingerprint. The helper tells you that the department asked. From there it is
the same as the first time: the department tells you the fingerprint in person or by phone, and you run
  sonsetseal authority inbox
  sonsetseal authority approve --name "<department name>" --key "<key fingerprint>"
The new certificate installs by itself. The department goes on sealing with the old one until then, and every file it sealed before
stays good. Do not withdraw the old certificate: that would refuse its files. If nobody approves in time, files wait in the Seal box
and are sealed once you do. Without a company share, the department runs "sonsetseal department renew", sends you the request file, and
installs the certificate you send back.

MAKE A COPY OF THE AUTHORITY (once, and again after you approve departments)
If the computer that holds the authority is lost and there is no copy, the company has to start over with every department. Put in a USB
stick and run:
  sonsetseal authority backup --to "<the USB stick>"
It writes one encrypted file and shows a recovery code. The code is shown once and stored nowhere, so write it on paper. Keep the paper
and the stick in two different places, both away from that computer: whoever has both can sign as your company. To put the authority on
another computer: sonsetseal authority restore --from "<the file>" and then authority autostart --install. "authority list" says when a new copy is due.

A LOST COMPUTER
Withdraw the department at once, and name the first day its computer may have been in the wrong hands:
  sonsetseal authority revoke --name "<department name>" --reason "laptop lost" --lost-on 2026-12-18
Everything the authority had on record before that day stays good. Everything else from that department is refused, whatever date it
carries. If you do not know the day yet, leave --lost-on out: then every file of that department is refused, and you can run the same command with the day later.
The record is kept by the authority helper, so it holds only what reached the share while the helper was running. "authority list" shows how
many seals are on record. The department then gets a new certificate on its new computer, set up like the first one.
A checking computer still on 0.4 refuses all of the department's files until it is updated.

FILES AND FINGERPRINTS (SHA 256). Put the program's fingerprint on your allow list if you use hash rules.
  Mac program          sonsetseal                              $MAC_HASH
  Mac window           File Seal                               $WINDOW_HASH
  Mac reader           sonsetseal-reader                       $READER_HASH
  Mac package          SonsetSeal-$VERSION-mac.pkg            $PKG_HASH
  Windows program      sonsetseal.exe                          $WIN_HASH
  Windows zip          SonsetSeal-$VERSION-windows-x64.zip    $ZIP_HASH
Every release has its own fingerprints. SHA256SUMS next to this note lists the fingerprint of every file in the release, in the
format "shasum -a 256 -c SHA256SUMS" (or "sha256sum -c") checks.

SIGNING STATUS
These files are NOT signed or notarized yet. If your policy requires a signature, tell Sonset which kind you need.
Options that need no purchase by you: allow the file by its fingerprint, or sign it with your own internal code signing certificate.
A person who downloads the Mac package and opens it by hand is stopped by macOS, because it is not signed. They can allow it in
System Settings, Privacy and Security. A package pushed by your management tool is not stopped this way.

MAC
- Push SonsetSeal-$VERSION-mac.pkg with a Jamf policy, or as an Intune unmanaged PKG. It installs the app File Seal in Applications.
  The command sonsetseal in /usr/local/bin is a link to the program inside the app. Leave the app where it is installed.
- Made for macOS 13 or newer. So far it has been run on macOS 27 only.
- Apple silicon only in this build.

WINDOWS
- Copy sonsetseal.exe from the zip to a folder such as C:\\Program Files\\Sonset (a Win32 app deployment through Intune works with any setup file and a silent command).
- Windows 64 bit (x64). It also runs on Windows on ARM through Microsoft's emulation.

SET UP A DEPARTMENT COMPUTER (one command, nothing to do afterwards)
On a Mac nobody needs to type it. Send the person the whole line, and they paste it into File Seal, which then shows the key to read
out to you and finishes by itself when you approve. On Windows, or if you push it yourself, run:
  sonsetseal setup --share "<company share folder>" --department "<department name>" --made-for "<team>" --pin-root <authority fingerprint>
The issuing department gives each department this whole command. The authority fingerprint (--pin-root) is printed when the
issuing department runs "authority share-setup". It makes the computer trust only the company's own authority, even though
everyone who can write into the share could put another one there. Setup prints a key fingerprint for the department.
It makes the department's key in the computer's own protected store, leaves a request in the company share, creates the
Seal box and Check box folders (in a folder called Sonset in the user's home folder) and starts both boxes at every login.
The department tells the issuing department that key fingerprint (in person or by phone, not through the share). The issuing
department then approves with one command: sonsetseal authority approve --name "<department name>" --key "<key fingerprint>"
The department's computer installs its certificate by itself and starts sealing.

WHICH FOLDERS THE CHECK BOX WATCHES
Besides its own Incoming folder, the check box watches the user's Downloads folder. Add --no-downloads to setup to leave
that out. Add other folders with --also-watch, as many times as you like, for example:
  --also-watch "<a synced SharePoint or OneDrive folder>"
  --also-watch "<a shared drive folder>"
Each folder must exist when you run setup. Run setup again to change the list.
A file in a watched folder that carries a seal is checked. A genuine one stays where it is and the user gets one short
message. A file that fails moves to the Rejected folder in the Check box with a note that says why, and the user gets a
message. A file that cannot be confirmed (the company's withdrawn list ran out, say) or cannot be read stays where it is
and the user gets one warning about it. A file with no seal is left alone: it is not moved, not named in a message and
not read beyond its last few bytes. Partly downloaded files wait until they are finished. Hidden files and links are skipped.
An email attachment is checked only once it has been saved into a watched folder (Downloads, for most mail programs).
The box never opens anyone's mailbox.
In a shared or synced folder, a failing file moves out for everyone who shares that folder. On Windows, files that OneDrive or SharePoint
has not downloaded to the computer yet are skipped until they are on it. Watching a very large folder is fine: a file
that has not changed is not read again, and the watched folders are looked at every ten seconds.
When IT publishes a new list of withdrawn certificates, files already judged are looked at again, so a withdrawal
reaches files that were fine when they arrived.

MESSAGES ON THE SCREEN
One short message for each batch of files, never one per file. Choose with --notify on setup: all (the default),
problems (only what needs a look) or off. Each box keeps its own choice. To see that messages arrive, run:
  sonsetseal notify-test
On a Mac the message is shown under the name Script Editor, so notifications for Script Editor must be allowed
(System Settings, Notifications, Script Editor) and Focus must be off.

LOGIN ITEMS (setup does this for you; this is only if you want to manage them by hand)
  sonsetseal seal-box autostart --folder "<seal box folder>" --install
  sonsetseal check-box autostart --folder "<check box folder>" --install
  (add --remove instead of --install to stop a box and take its login item away)
--install writes the login item and starts the box now. It is one small file in the user's own LaunchAgents folder on a
Mac, or in the user's Startup folder on Windows. Each login item has its own name, made from the box folder's full
path, so several boxes on one computer never clash. A box starts again by itself if it ever stops, and only one copy
of a box runs at a time. On a Mac the system does the restarting. On Windows the Startup file runs the supervisor: it
starts the box again 10 seconds after it ends, then 20, 40 and so on up to 5 minutes if it keeps falling over, and writes
each restart to log.txt in the box folder. Ending a box in Task Manager therefore only restarts it. To stop a box for good
use "autostart --remove" or "uninstall" (or delete the login item file: the supervisor and the box then stop by themselves
within about ten seconds). If someone ends the supervisor by hand, the box keeps running but is not restarted if it stops,
until the next sign in or until "autostart --install" is run again.

REMOVE IT
  sonsetseal uninstall
This stops both boxes, removes their login items and removes the department's keys from the computer's protected
store. On the computer that holds the authority it leaves the authority helper running, because the whole company depends on it. Every file in the box folders and in the watched folders stays exactly where it is. Then delete the program
file (on a Mac: the app File Seal and the link /usr/local/bin/sonsetseal), and the folder .sonsetseal in the user's home folder if you want the settings gone too.
Never delete that folder on the computer that holds the authority: the company's authority and its secret key are in it.
EOF

# One checksum file in the standard format, covering every file in the release, so a download can be verified with one command.
# The two programs are also released on their own, so the fingerprints in the IT note can be checked against files you can download.
cp "$OUT/osx-arm64/sonsetseal" "$OUT/sonsetseal-$VERSION-macos-arm64"
cp "$OUT/win-x64/sonsetseal.exe" "$OUT/sonsetseal-$VERSION-windows-x64.exe"
( cd "$OUT" && shasum -a 256 "SonsetSeal-$VERSION-mac.pkg" "SonsetSeal-$VERSION-windows-x64.zip" "sonsetseal-$VERSION-macos-arm64" "sonsetseal-$VERSION-windows-x64.exe" "FOR_IT.txt" > SHA256SUMS )
printf 'SHA256 fingerprints\nmac program   %s\nmac package   %s\nwin program   %s\nwin zip       %s\n' "$MAC_HASH" "$PKG_HASH" "$WIN_HASH" "$ZIP_HASH" > "$OUT/SHA256.txt"
echo "Built in $OUT:"
ls -la "$OUT" | grep -E "pkg|zip|IT|SHA" | awk '{print "  " $5 "  " $9 " " $10 " " $11}'
